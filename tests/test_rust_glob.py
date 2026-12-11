"""The platform expands a shell pattern into the paths Python's `glob.glob` gives, in the same order:
wildcards, character sets, hidden names, a trailing separator, links, and literal names that hold a
wildcard character."""
import glob
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.support.rust_probe import built_example

FILES = ("a.js", "b.py", ".hidden.js", "sub/c.js", "sub/.d.js", "sub/deeper/e.js", "x*y/f.js", "[ab].txt", "café.js",
         ".dot/g.js", "other/h.js")


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class GlobMatchesPython(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-platform", "files_probe")

    def setUp(self):
        self.tree = Path(tempfile.mkdtemp(prefix="glob-")).resolve()
        self.addCleanup(shutil.rmtree, self.tree, True)
        for name in FILES:
            (self.tree / name).parent.mkdir(parents=True, exist_ok=True)
            (self.tree / name).write_text("x\n", encoding="utf-8")
        os.symlink("sub", self.tree / "linked-sub")
        os.symlink("missing", self.tree / "dangling.js")
        locked = self.tree / "locked"
        (locked / "inside").mkdir(parents=True)
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o755)

    def compare(self, pattern: str, cwd: Path) -> list:
        """Expand a pattern with Python and with the probe and compare the paths. Takes the pattern and
        the current folder. Returns the probe's paths."""
        before = os.getcwd()
        os.chdir(cwd)
        try:
            python = glob.glob(pattern)
        finally:
            os.chdir(before)
        rust = json.loads(subprocess.run([str(self.tool), "glob", pattern], capture_output=True, text=True, check=True,
                                         cwd=cwd).stdout)
        self.assertEqual(python, rust, pattern)
        return rust

    def test_each_pattern_names_what_python_names(self):
        patterns = ["*", "*.js", "?.py", "[ab].*", "[!a]*", "*/", "*/*.js", "sub/*", "sub/**", "**/*.js", ".*", "sub/.*",
                    "x*y/*", "[[]ab].txt", "linked-sub/*", "*/deeper/*", "dangling.js", "missing*", "sub/", "sub",
                    "caf?.js", "locked/*", "*/inside", "", "nowhere/*", "sub//c.js", "./sub/*.js", "*.JS"]
        for pattern in patterns:
            self.compare(pattern, self.tree)
            self.compare(str(self.tree / pattern) if pattern else "", self.tree.parent)

    def test_a_pattern_names_hidden_files_only_when_it_starts_with_a_dot(self):
        self.assertNotIn(".hidden.js", self.compare("*.js", self.tree))
        self.assertIn(".hidden.js", self.compare(".*.js", self.tree))


if __name__ == "__main__":
    unittest.main()
