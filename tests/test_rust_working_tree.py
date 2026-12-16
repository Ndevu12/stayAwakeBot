"""saw-git's working-tree query gives main's answer for a tree as committed, a changed, staged or deleted file, a
conflict and files git does not track, and never yes where main says no."""
import json
import os
import shutil
import subprocess
import time
import unittest
from pathlib import Path

from stayawake.bots.security import hook
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class TreesHoldTheirCommitAsMainSays(GitSandbox):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tool = built_example("saw-git", "working_tree_probe")

    def answers(self, repo: Path) -> tuple:
        """Ask main and the probe whether a tree holds its HEAD. Takes the repository. Returns both answers."""
        head = self.rev(repo)
        folders = {"empty_hooks": str(self.root / "saw" / "hooks"), "neutral": str(self.root / "saw" / "neutral" / "dir")}
        request = json.dumps({**folders, "root": str(repo), "commit": head})
        line = subprocess.run([str(self.tool)], input=request, capture_output=True, text=True, check=True).stdout
        return hook._holds_its_commit(repo, head), json.loads(line)["holds"]

    def committed(self, name: str) -> Path:
        repo = self.new_repo(name)
        self.write(repo, "a.js", "module.exports = 1;\n")
        self.write(repo, "lib/b.js", "module.exports = 2;\n")
        self.commit(repo, "files")
        time.sleep(0.01)
        return repo

    def test_main_and_the_rust_agree_on_the_plain_states(self):
        cases = {"as committed": lambda repo: None,
                 "a file changed at its size": lambda repo: self.write(repo, "a.js", "module.exports = 9;\n"),
                 "a file changed in size": lambda repo: self.write(repo, "a.js", "module.exports = 10;\n"),
                 "a change staged": lambda repo: (self.write(repo, "lib/b.js", "x\n"), self.git(repo, "add", "lib/b.js")),
                 "a file deleted": lambda repo: (repo / "a.js").unlink(),
                 "files git does not track": lambda repo: self.write(repo, "new/c.js", "module.exports = 3;\n")}
        for name, change in cases.items():
            with self.subTest(case=name):
                repo = self.committed(name.replace(" ", "-"))
                change(repo)
                main, rust = self.answers(repo)
                self.assertEqual(rust, main)
                self.assertEqual(main, name in ("as committed", "files git does not track"))

    def test_a_conflict_holds_nothing(self):
        repo = self.committed("conflict")
        self.git(repo, "checkout", "-q", "-b", "side")
        self.write(repo, "a.js", "side\n")
        self.commit(repo, "side")
        self.git(repo, "checkout", "-q", "main")
        self.write(repo, "a.js", "main\n")
        self.commit(repo, "main")
        subprocess.run(["git", "-C", str(repo), "merge", "-q", "side"], capture_output=True)
        self.assertEqual(self.answers(repo), (False, False))

    def test_the_rust_never_says_yes_where_main_says_no(self):
        def same_bytes_written_again(repo):
            path = repo / "a.js"
            path.write_bytes(path.read_bytes())

        def executable(repo):
            (repo / "a.js").chmod(0o755)

        def executable_bit_ignored(repo):
            self.git(repo, "config", "core.fileMode", "false")
            (repo / "a.js").chmod(0o755)

        for name, change in {"the same bytes written again": same_bytes_written_again, "made executable": executable,
                             "made executable, the bit ignored": executable_bit_ignored}.items():
            with self.subTest(case=name):
                repo = self.committed(name.replace(" ", "-").replace(",", ""))
                change(repo)
                main, rust = self.answers(repo)
                self.assertTrue(main or not rust, (main, rust))


if __name__ == "__main__":
    unittest.main()
