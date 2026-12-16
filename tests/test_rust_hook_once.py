"""The Rust `saw hook run` answers once per git command, as main's hook does: the same hook event run twice by one
git command gives the first outcome without judging again, and an infected warning never names again a finding that
command already showed. Run under a real git checkout, compared with main's hook run the same way. The infected
samples are built at runtime."""
import os
import shutil
import subprocess
import sys
import unittest

from tests.support import samples
from tests.support.gitrepo import GitSandbox
from tests.support.isolation import PREFIX, environment_for
from tests.support.rust_probe import REPO_ROOT, built_program

_HOOK = """#!/bin/sh
"$SAW_UNDER_TEST" hook run post-checkout 0000000000000000000000000000000000000000 "$2" 1
echo "first: $?" >&2
"$SAW_UNDER_TEST" hook run post-checkout 0000000000000000000000000000000000000000 "$2" 1
echo "again: $?" >&2
"$SAW_UNDER_TEST" hook run post-merge 0
echo "other event: $?" >&2
exit 0
"""


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class TheHookAnswersOncePerGitCommand(GitSandbox):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.saw = built_program("saw-cli", "saw")

    def checked_out(self, side: str, program: str) -> str:
        """Check out a branch of an infected repository under a hook that runs a saw three times. Takes the side and
        the program. Returns what git printed, with the repository written as REPO."""
        home = self.owned(self.root / f"{PREFIX}{side}")
        home.mkdir()
        repo = self.new_repo(f"{side}/checked-out")
        samples.write_infected_project(repo / "app")
        self.commit(repo, "files")
        self.git(repo, "branch", "other")
        hooks = self.owned(self.root / f"{side}-hooks")
        hooks.mkdir()
        (hooks / "post-checkout").write_text(_HOOK)
        (hooks / "post-checkout").chmod(0o755)
        self.git(repo, "config", "core.hooksPath", str(hooks))
        absolute = os.pathsep.join(folder for folder in os.environ.get("PATH", "").split(os.pathsep) if os.path.isabs(folder))
        variables = {**os.environ, **environment_for(home), "TMPDIR": str(self.root), "SAW_UNDER_TEST": program, "PATH": absolute}
        done = subprocess.run(["git", "-C", str(repo), "checkout", "-q", "other"], env=variables, capture_output=True,
                              text=True, stdin=subprocess.DEVNULL, timeout=600)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stderr.replace(str(repo), "REPO")

    def test_one_checkout_answers_each_event_once_as_mains_hook_does(self):
        mains_saw = self.owned(self.root / "mains-saw")
        mains_saw.write_text(f'#!/bin/sh\nPYTHONPATH="{REPO_ROOT / "src"}" exec "{sys.executable}" -m stayawake "$@"\n')
        mains_saw.chmod(0o755)
        mains = self.checked_out("main", str(mains_saw))
        rusts = self.checked_out("rust", str(self.saw))
        self.assertEqual(rusts, mains)
        self.assertIn("again: 1", rusts)
        self.assertEqual(rusts.split("again: 1")[0].count("WORM DETECTED"), 1, rusts)

if __name__ == "__main__":
    unittest.main()
