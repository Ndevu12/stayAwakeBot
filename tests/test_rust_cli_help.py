"""The Rust saw prints every command's help exactly as main's saw does, and none uses an internal term."""
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from stayawake.utils import env
from tests.support import command_tree
from tests.support.rust_probe import built_example
from tests.test_command_text_in_plain_words import _INTERNAL_TERMS

REPO_ROOT = Path(__file__).resolve().parents[1]
COLUMNS = [20, 40, 60, 79, 80, 100, 120, 200]
# "Read-only" tells an operator the command changes nothing; a package's entry points are the files it runs from.
PLAIN_IN = {"scan": ("Read-only", "entry points"), "audit": ("Read-only",), "guard check": ("Read-only",)}


def main_help(parser, columns: int) -> str:
    with env.running_in({**os.environ, "COLUMNS": str(columns), "NO_COLOR": "1", "PYTHON_COLORS": "0"}):
        return parser.format_help()


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
@unittest.skipUnless(sys.version_info >= (3, 13), "help is compared with the layout Python 3.13 introduced")
class HelpIsPrintedAsMainPrintsIt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-cli", "help_probe")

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


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class NoHelpUsesAnInternalTerm(unittest.TestCase):
    def test_no_command_help_uses_saws_internal_terms(self):
        paths = [path for path, _ in command_tree.command_paths()]
        lines = "".join(json.dumps({"path": path, "columns": 200}) + "\n" for path in paths)
        done = subprocess.run([str(built_example("saw-cli", "help_probe"))], input=lines, capture_output=True, text=True, check=True)
        printed = [json.loads(line)["help"] for line in done.stdout.splitlines()]
        self.assertEqual(len(printed), len(paths))
        for path, text in zip(paths, printed):
            self.assertTrue(text, path)
            allowed = PLAIN_IN.get(" ".join(path), ())
            self.assertEqual([], [term for term in _INTERNAL_TERMS if term in text and term not in allowed], path)


if __name__ == "__main__":
    unittest.main()
