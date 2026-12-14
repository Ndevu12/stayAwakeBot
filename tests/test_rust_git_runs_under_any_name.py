"""The engine reads what git runs for a repository whose paths are not UTF-8 as main reads it: every
byte of the folder, of each settings file git reports it reads, of the hooks folder and of a
submodule's path kept, with the same findings as main's scan."""
import os
import shutil
import subprocess
import unittest
from pathlib import Path

from tests.support.git_exec_cases import PIPED
from tests.support.gitrepo import GitSandbox
from tests.support.local_scans import mains_scans, rusts_scans
from tests.support.rust_probe import built_example

RUNS_THE_SCRIPT = b"[core]\n\tfsmonitor = sh ./scripts/run.sh\n"


def named(folder: Path, name: bytes) -> Path:
    """Name a path by its bytes. Takes the folder and the name. Returns the path."""
    return Path(os.fsdecode(os.path.join(os.fsencode(folder), name)))


def put(folder: Path, rel: bytes, data: bytes | str, *, runs: bool = False) -> None:
    """Write a file named by its bytes. Takes the folder, the name, the content and whether it runs."""
    path = os.path.join(os.fsencode(folder), rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as file:
        file.write(data.encode() if isinstance(data, str) else data)
    if runs:
        os.chmod(path, 0o755)


def add_settings(repo: Path, settings: bytes) -> None:
    """Add settings to a repository's own settings file. Takes the repository and the settings."""
    with open(os.path.join(os.fsencode(repo), b".git/config"), "ab") as file:
        file.write(settings)


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class GitRunsAreReadUnderAnyNameAsMainReadsThem(GitSandbox):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tool = built_example("saw-engine", "scan_local_probe")

    def setUp(self):
        super().setUp()
        self.home = self.owned(self.root / "home")
        self.home.mkdir()

    def findings(self, pattern: str) -> list[dict]:
        """Scan what a pattern names with main's worker and with the engine, and require the same
        verdicts and findings. Takes the pattern. Returns main's findings, every target's in turn."""
        main = mains_scans([pattern], str(self.home))
        rust = rusts_scans(self.tool, [pattern], str(self.home))
        self.assertEqual([(found["verdict"], found["findings"]) for found in main],
                         [(found["verdict"], found["findings"]) for found in rust])
        return [finding for found in main for finding in found["findings"]]

    def repository(self, folder: Path, name: bytes) -> Path:
        """Make a committed repository holding a script that fetches and runs code. Takes the folder
        and the repository's name. Returns it."""
        repo = named(folder, name)
        repo.mkdir(parents=True)
        self.git(repo, "init", "-q", "-b", "main")
        for key, value in (("user.email", "t@t.test"), ("user.name", "T"), ("commit.gpgsign", "false")):
            self.git(repo, "config", key, value)
        put(repo, b"README.md", "readme\n")
        self.commit(repo, "init")
        put(repo, b"scripts/run.sh", f"#!/bin/sh\n{PIPED}\n")
        return repo

    def flagged(self, pattern: str) -> set[tuple[str, str]]:
        """Scan what a pattern names on both sides. Takes the pattern. Returns each finding's
        signature and path."""
        return {(finding["signature_id"], finding["path"]) for finding in self.findings(pattern)}

    def test_what_git_runs_in_a_repository_whose_folder_is_not_utf8_is_found(self):
        cases = {
            "fsmonitor": (RUNS_THE_SCRIPT, ".git/config"),
            "include": (b"[include]\n\tpath = extra.cfg\n", ".git/extra.cfg"),
            "include_if": (b'[includeIf "onbranch:main"]\n\tpath = extra.cfg\n', ".git/extra.cfg"),
            "hooks_path": (b"[core]\n\thooksPath = myhooks\n", "myhooks/post-checkout"),
            "hook": (b"", ".git/hooks/post-checkout"),
        }
        for case, (settings, place) in cases.items():
            with self.subTest(case):
                folder = self.owned(self.root / case)
                repo = self.repository(folder, b"r\xff")
                add_settings(repo, settings)
                put(repo, b".git/extra.cfg", RUNS_THE_SCRIPT)
                put(repo, b"myhooks/post-checkout", f"#!/bin/sh\n{PIPED}\n", runs=True)
                if case == "hook":
                    put(repo, b".git/hooks/post-checkout", f"#!/bin/sh\n{PIPED}\n", runs=True)
                self.assertIn(("git-exec-payload", place), self.flagged(f"{folder}/*"))

    def test_an_include_whose_whole_path_is_not_utf8_is_read_from_the_file_git_reads(self):
        for root in (b"r\xff", b"ok"):
            with self.subTest(root=root):
                folder = self.owned(self.root / f"absolute-{root.hex()}")
                repo = self.repository(folder, root)
                add_settings(repo, b"[include]\n\tpath = " + os.path.join(os.fsencode(repo), b".git/e\xff.cfg") + b"\n")
                put(repo, b".git/e\xff.cfg", RUNS_THE_SCRIPT)
                self.assertIn(("git-exec-payload", ".git/e\udcff.cfg"), self.flagged(f"{folder}/*"))

    def test_a_hooks_folder_that_is_not_utf8_is_read_and_not_its_look_alike(self):
        for look_alike in (False, True):
            with self.subTest(look_alike=look_alike):
                folder = self.owned(self.root / f"hooks-{look_alike}")
                repo = self.repository(folder, b"repo")
                add_settings(repo, b"[core]\n\thooksPath = h\xff\n")
                put(repo, b"h\xff/post-checkout", f"#!/bin/sh\n{PIPED}\n", runs=True)
                if look_alike:
                    put(repo, "h�/post-checkout".encode(), "#!/bin/sh\necho ok\n", runs=True)
                self.assertIn(("git-exec-payload", "h\udcff/post-checkout"), self.flagged(f"{folder}/*"))

    def test_an_included_file_that_is_not_utf8_is_read_and_not_its_look_alike(self):
        for look_alike in (False, True):
            with self.subTest(look_alike=look_alike):
                folder = self.owned(self.root / f"include-{look_alike}")
                repo = self.repository(folder, b"repo")
                add_settings(repo, b"[include]\n\tpath = e\xff.cfg\n")
                put(repo, b".git/e\xff.cfg", RUNS_THE_SCRIPT)
                if look_alike:
                    put(repo, ".git/e�.cfg".encode(), "[core]\n\tpager = less\n")
                self.assertIn(("git-exec-payload", ".git/e\udcff.cfg"), self.flagged(f"{folder}/*"))

    def test_a_submodule_whose_path_is_not_utf8_has_its_hooks_read(self):
        folder = self.owned(self.root / "super")
        repo = self.repository(folder, b"repo")
        submodule = self.repository(repo, b"s\xff")
        put(submodule, b".git/hooks/post-checkout", f"#!/bin/sh\n{PIPED}\n", runs=True)
        for args in (["add", os.fsdecode(b"s\xff")], ["commit", "-qm", "submodule"]):
            subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
        self.assertIn(("git-exec-payload", "s\udcff/.git/hooks/post-checkout"), self.flagged(f"{folder}/*"))


if __name__ == "__main__":
    unittest.main()
