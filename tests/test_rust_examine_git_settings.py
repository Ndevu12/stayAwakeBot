"""The engine reads what git runs for a repository while it examines it, and judges the commands,
hooks and includes it finds as main's scan of the repository does."""
import shutil
import unittest

from tests.support import samples
from tests.support.examination import mains_result, rusts_result
from tests.support.git_exec_cases import EVERY_KIND_OF_COMMAND, PIPED, write_settings
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example

SCRIPTS_THE_SETTINGS_RUN = ("scripts/run.sh", "conv.sh", "merge.sh", "clean.sh", "credential.sh", "pager.sh")


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class GitSettingsAreExaminedAsMainExaminesThem(GitSandbox):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tool = built_example("saw-engine", "examine_probe")

    def setUp(self):
        super().setUp()
        self.home = str(self.owned(self.root / "home"))
        self.repo = self.new_repo("project")
        self.write(self.repo, "README.md", "readme\n")
        self.commit(self.repo, "init")

    def both(self, include_only=None) -> dict:
        """Examine the repository with main and with the engine, and require the same result. Takes the
        files the examination is narrowed to. Returns main's result."""
        main = mains_result(self.repo, include_only, self.home)
        self.assertEqual(main, rusts_result(self.tool, self.repo, include_only, self.home))
        return main

    def hook(self, name: str, text: str) -> None:
        hook = self.repo / ".git" / "hooks" / name
        hook.write_text(text)
        hook.chmod(0o755)

    def test_commands_and_hooks_that_fetch_and_run_are_judged_as_main_judges_them(self):
        write_settings(self.repo / ".git" / "config", EVERY_KIND_OF_COMMAND)
        for script in SCRIPTS_THE_SETTINGS_RUN:
            self.write(self.repo, script, f"#!/bin/sh\n{PIPED}\n")
        self.hook("post-checkout", f"#!/bin/sh\n{PIPED}\n")
        self.hook("pre-commit", "# STAND-IN SAW HOOK\nSTAND-IN UNALTERED\n")
        samples.write_infected_project(self.repo / "app")
        main = self.both()
        self.assertTrue(any(finding["path"].startswith(".git/") for finding in main["findings"]))
        self.assertTrue(any(finding["path"].startswith("app/") for finding in main["findings"]))

    def test_a_narrowed_examination_still_reads_the_repositorys_settings(self):
        write_settings(self.repo / ".git" / "config", "[core]\n\tfsmonitor = sh ./scripts/run.sh\n")
        self.write(self.repo, "scripts/run.sh", f"#!/bin/sh\n{PIPED}\n")
        self.write(self.repo, "notes.txt", "plain\n")
        main = self.both(["notes.txt"])
        self.assertTrue(main["findings"])

    def test_settings_that_cannot_be_read_are_recorded_as_main_records_them(self):
        write_settings(self.repo / ".git" / "config", "[include]\n\tpath = ~/missing.cfg\n[core]\n\tpager = sh ./p.sh\n")
        self.write(self.repo, "p.sh", f"{PIPED}\n")
        self.both()

    def test_a_folder_that_is_no_repository_has_no_settings_to_read(self):
        folder = self.owned(self.root / "plain-folder")
        samples.write_infected_project(folder)
        main = mains_result(folder, None, self.home)
        self.assertEqual(main, rusts_result(self.tool, folder, None, self.home))


if __name__ == "__main__":
    unittest.main()
