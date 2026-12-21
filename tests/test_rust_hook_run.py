"""The Rust `saw hook run` judges the repository a git hook runs in on the engine. A clone reads as main's hook
reads it, infected or clean, and a pull into a repository whose commit already holds a payload is reported, where
main's hook, reading only the files the pull changed, stays silent. The infected samples are built at runtime."""
import contextlib
import io
import os
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import hook
from tests.support import samples
from tests.support.gitrepo import GitSandbox
from tests.support.isolation import PREFIX, environment_for
from tests.support.rust_probe import built_program

_NO_COMMIT = "0" * 40


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class TheHookJudgesTheRepositoryOnTheEngine(GitSandbox):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.saw = built_program("saw-cli", "saw")

    def home(self, side: str) -> Path:
        made = self.owned(self.root / f"{PREFIX}{side}")
        made.mkdir(parents=True, exist_ok=True)
        return made

    def mains(self, repo: Path, event: str, *args: str, extra: dict | None = None) -> tuple:
        """Run main's hook for an event in a repository. Returns its exit status and what it printed."""
        err = io.StringIO()
        pointed_home = {**environment_for(self.home("main")), **(extra or {})}
        with mock.patch.dict(os.environ, pointed_home), contextlib.chdir(repo), contextlib.redirect_stderr(err):
            status = hook.run_event(event, list(args))
        return status, err.getvalue()

    def rusts(self, repo: Path, event: str, *args: str, extra: dict | None = None) -> tuple:
        """Run the Rust hook for an event in a repository. Returns its exit status and what it printed."""
        variables = {**os.environ, **environment_for(self.home("rust")), "TMPDIR": str(self.root), **(extra or {})}
        done = subprocess.run([str(self.saw), "hook", "run", event, *args], cwd=repo, env=variables,
                              capture_output=True, text=True)
        return done.returncode, done.stderr

    def repository(self, name: str, infected: bool) -> Path:
        repo = self.new_repo(name)
        self.write(repo, "README.md", "readme\n")
        if infected:
            samples.write_infected_project(repo / "app")
        self.commit(repo, "files")
        return repo

    def test_a_clone_reads_as_mains_hook_reads_it(self):
        for infected in (True, False):
            with self.subTest(infected=infected):
                repo = self.repository(f"clone-{infected}", infected)
                args = (_NO_COMMIT, self.rev(repo), "1")
                mains = self.mains(repo, "post-checkout", *args)
                rusts = self.rusts(repo, "post-checkout", *args)
                self.assertEqual(mains[0], 1 if infected else 0)
                self.assertIn("WORM DETECTED" if infected else "scanned clean.", mains[1])
                if infected:
                    self.assertEqual(rusts, mains)
                else:
                    self.assertEqual(rusts, (0, ""), "a clean clone with no one reading is quiet on the Rust build")

    def test_a_pull_into_a_commit_that_already_holds_a_payload_is_reported(self):
        repo = self.repository("pulled", infected=True)
        before = self.rev(repo)
        self.write(repo, "docs/notes.md", "notes\n")
        self.commit(repo, "notes")
        self.git(repo, "update-ref", "ORIG_HEAD", before)
        self.assertEqual(self.mains(repo, "post-merge", "0"), (0, ""))
        status, printed = self.rusts(repo, "post-merge", "0")
        self.assertEqual(status, 1)
        self.assertIn("WORM DETECTED in freshly-landed code", printed)

    def test_a_hook_switched_off_or_outside_a_repository_does_nothing(self):
        repo = self.repository("switched-off", infected=True)
        off = {"SAW_HOOK_DISABLED": "1"}
        args = (_NO_COMMIT, self.rev(repo), "1")
        self.assertEqual(self.rusts(repo, "post-checkout", *args, extra=off), self.mains(repo, "post-checkout", *args, extra=off))
        outside = self.owned(self.root / "outside")
        outside.mkdir()
        self.assertEqual(self.rusts(outside, "post-merge", "0"), (0, ""))


if __name__ == "__main__":
    unittest.main()
