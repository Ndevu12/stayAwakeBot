"""The Rust `saw hook repair` prints what main's prints and leaves the same files behind: with nothing
installed, after a clean install, with one of saw's hooks deleted or changed, with the saw the hooks
name gone, with a seeded repository's hook gone, and with saw's hooks changed in a folder saw does not
write, each in text and in the `--json` document. Each side runs in a home of its own. Paths are
compared with that side's home written as <HOME>."""
import os
import shutil
import unittest
from pathlib import Path

from tests.test_rust_hook_install import HookCommandParity


def _own_hooks(home: Path) -> Path:
    return home / ".config" / "saw" / "git-template" / "hooks"


def _append(path: Path, text: str) -> None:
    path.write_text(path.read_text() + text)


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class HookRepairWritesWhatMainWrites(HookCommandParity):

    def both_ways(self, name: str, *before, prepare=None) -> dict:
        """Run the steps then `saw hook repair` on both sides, once in text and once for `--json`, each
        in fresh homes. Returns main's output for each."""
        printed = {}
        for flags in ((), ("--json",)):
            with self.subTest(case=name, flags=flags):
                homes = self.homes(f"{name}{'-json' if flags else ''}", prepare)
                printed[flags] = self.assert_same(*homes, *before, ("repair", *flags))
        return printed

    def test_a_repair_with_nothing_installed(self):
        printed = self.both_ways("nothing")
        self.assertEqual(printed[()], ("scan-on-clone has not seeded anything on this account; nothing to repair.\n", "", 0))
        self.assertIn('"changed": [', printed[("--json",)][0])

    def test_a_repair_after_a_clean_install(self):
        printed = self.both_ways("clean", ("install",))
        self.assertIn("✓ every hook saw installs is in place.", printed[()][0])
        self.assertEqual(printed[()][2], 0)

    def test_a_repair_with_one_of_saws_hooks_deleted(self):
        def delete(home: Path) -> None:
            (_own_hooks(home) / "post-merge").unlink()
        printed = self.both_ways("deleted", ("install",), delete)
        self.assertEqual(printed[()][2], 0)

    def test_a_repair_with_one_of_saws_hooks_changed(self):
        def alter(home: Path) -> None:
            _append(_own_hooks(home) / "post-checkout", "echo changed\n")
        printed = self.both_ways("altered", ("install",), alter)
        self.assertIn("the changed copy was moved aside and kept", printed[()][0])

    def test_a_repair_when_the_saw_the_hooks_name_is_gone(self):
        def name_a_gone_saw(home: Path) -> None:
            ran, gone = str(home / "bin" / "saw"), str(home / "gone" / "saw")
            for path in [home / ".gitconfig", *home.rglob("*")]:
                if path.is_file() and not path.is_symlink() and path.parent != home / "bin":
                    text = path.read_text(errors="replace")
                    if ran in text:
                        path.write_text(text.replace(ran, gone))
        printed = self.both_ways("gone-saw", ("install", "~/code"), name_a_gone_saw, prepare=self.repositories)
        self.assertIn("brought up to date", printed[()][0])

    def test_a_repair_with_a_seeded_repositorys_hook_gone(self):
        def delete(home: Path) -> None:
            (home / "code" / "a" / ".git" / "hooks" / "post-merge").unlink()
        printed = self.both_ways("seeded-gone", ("install", "~/code"), delete, prepare=self.repositories)
        self.assertIn("saw's hooks that were missing were put back.", printed[()][0])

    def test_a_repair_with_saws_hook_changed_in_a_repositorys_own_folder(self):
        def redirect(home: Path) -> None:
            repository = home / "code" / "a"
            (repository / ".githooks").mkdir()
            copy = repository / ".githooks" / "post-merge"
            copy.write_text((_own_hooks(home) / "post-merge").read_text() + "echo changed\n")
            copy.chmod(0o755)
            self.git(home, "-C", str(repository), "config", "core.hooksPath", ".githooks")
        printed = self.both_ways("worktree-folder", ("install", "~/code"), redirect, prepare=self.repositories)
        self.assertIn("were not rewritten: it lies inside a git working tree.", printed[()][0])
        self.assertEqual(printed[()][2], 3)

    def test_a_repair_with_saws_hook_changed_in_a_refused_hooks_folder(self):
        def share(home: Path) -> None:
            (home / "shared-hooks").mkdir(mode=0o700)
            self.git(home, "config", "--global", "core.hooksPath", str(home / "shared-hooks"))

        def open_to_others(home: Path) -> None:
            _append(home / "shared-hooks" / "post-checkout", "echo changed\n")
            (home / "shared-hooks").chmod(0o777)
        printed = self.both_ways("refused-folder", ("install",), open_to_others, prepare=share)
        self.assertIn("1 of saw's hook file(s) there were not rewritten.", printed[()][0])


if __name__ == "__main__":
    unittest.main()
