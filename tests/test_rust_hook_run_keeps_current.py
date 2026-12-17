"""The Rust `saw hook run` brings the repository a hook runs in up to the full, current set of saw's hooks
before it judges anything, printing what main's hook prints and leaving the same hooks: a hook that is
gone put back, nothing to do, no install record, a repository whose settings move its hooks and a hook
git ran from its settings. Each side runs in a home of its own, installed by its own `saw hook install`."""
import contextlib
import io
import os
import shutil
import stat
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import hook, hookscript
from tests.test_rust_hook_install import HookCommandParity

_EVENT = ("post-merge", "0")
_FORCED_COLOUR = {"CLICOLOR_FORCE": "1", "TERM": "xterm-256color", "COLORTERM": ""}


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class TheHookKeepsTheRepositorysHooksCurrent(HookCommandParity):

    def installed(self, name: str) -> tuple[Path, Path]:
        """Make both homes with two repositories under ~/code and install saw's hooks into them, each
        side with its own install. Returns main's home and the Rust home."""
        main, rust = self.homes(name, self.repositories)
        self.assert_same(main, rust, ("install", "~/code"))
        return main, rust

    def hook_variables(self, home: Path, colour: bool) -> dict:
        return {**self.variables(home), "TMPDIR": str(self.root), **(_FORCED_COLOUR if colour else {})}

    def mains_hook(self, home: Path, from_settings: bool, colour: bool) -> tuple:
        """Run main's hook for a merge in ~/code/a. Returns what it printed on each stream and its exit status."""
        program = str(home / "bin" / "saw")
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, self.hook_variables(home, colour)), \
                contextlib.chdir(home / "code" / "a"), \
                mock.patch.object(hook, "_saw_executable", lambda: program), \
                mock.patch.object(hookscript, "saw_executable", lambda: program), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = hook.run_event(_EVENT[0], list(_EVENT[1:]), from_settings=from_settings)
        return self.plain(home, out.getvalue()), self.plain(home, err.getvalue()), code

    def rusts_hook(self, home: Path, from_settings: bool, colour: bool) -> tuple:
        """Run the Rust hook for a merge in ~/code/a. Returns what it printed on each stream and its exit status."""
        settings = ["--from-settings"] if from_settings else []
        done = subprocess.run([str(self.saw), "hook", "run", *settings, *_EVENT], cwd=home / "code" / "a",
                              env={**os.environ, **self.hook_variables(home, colour)}, capture_output=True, text=True)
        return self.plain(home, done.stdout), self.plain(home, done.stderr), done.returncode

    def hooks(self, home: Path) -> dict:
        """List ~/code/a's hooks folder: each name with its kind, mode and contents."""
        found = {}
        for path in sorted((home / "code" / "a" / ".git" / "hooks").iterdir()):
            kind = "folder" if path.is_dir() else "file"
            body = self.plain(home, path.read_text()) if kind == "file" else ""
            found[path.name] = (kind, oct(stat.S_IMODE(path.lstat().st_mode)), body)
        return found

    def assert_same_run(self, main: Path, rust: Path, change, *, from_settings=False, colour=False) -> tuple:
        """Change both homes alike, run the hook on each side and compare what each printed, its exit
        status and the hooks folder it left. Returns main's output."""
        change(main)
        change(rust)
        printed = self.mains_hook(main, from_settings, colour)
        self.assertEqual(self.rusts_hook(rust, from_settings, colour), printed)
        self.assertEqual(self.hooks(rust), self.hooks(main))
        return printed

    @staticmethod
    def remove_post_merge(home: Path) -> None:
        (home / "code" / "a" / ".git" / "hooks" / "post-merge").unlink()

    def test_a_hook_that_is_gone_is_put_back(self):
        main, rust = self.installed("gone")
        for colour in (False, True):
            with self.subTest(colour=colour):
                out, err, code = self.assert_same_run(main, rust, self.remove_post_merge, colour=colour)
                self.assertIn("StayAwakeBot: brought this repository's hooks up to date (post-merge)", err)
                self.assertEqual(colour and "NO_COLOR" not in os.environ, "\x1b[" in err)
                self.assertEqual((out, code), ("", 0))
                self.assertTrue((main / "code" / "a" / ".git" / "hooks" / "post-merge").is_file())

    def test_nothing_to_do(self):
        out, err, code = self.assert_same_run(*self.installed("current"), lambda home: None)
        self.assertEqual((out, err, code), ("", "", 0))

    def test_no_install_record(self):
        def forget(home: Path) -> None:
            self.remove_post_merge(home)
            (home / ".config" / "saw" / "hook-install.json").unlink()
        main, rust = self.installed("no-record")
        self.assertEqual(self.assert_same_run(main, rust, forget), ("", "", 0))
        self.assertFalse((main / "code" / "a" / ".git" / "hooks" / "post-merge").exists())

    def test_a_repository_whose_settings_move_its_hooks(self):
        def move(home: Path) -> None:
            self.remove_post_merge(home)
            self.git(home, "-C", str(home / "code" / "a"), "config", "core.hooksPath", str(home / "elsewhere"))
        main, rust = self.installed("moved")
        _, err, _ = self.assert_same_run(main, rust, move)
        self.assertNotIn("up to date", err)
        self.assertFalse((main / "code" / "a" / ".git" / "hooks" / "post-merge").exists())

    def test_a_hook_git_ran_from_its_settings(self):
        main, rust = self.installed("from-settings")
        self.assertEqual(self.assert_same_run(main, rust, self.remove_post_merge, from_settings=True), ("", "", 0))
        self.assertFalse((main / "code" / "a" / ".git" / "hooks" / "post-merge").exists())


if __name__ == "__main__":
    unittest.main()
