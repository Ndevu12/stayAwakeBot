"""The engine says when each finding in a repository went in, from the repository's own history,
as main's scan with `--json` does, and notes why any finding is left undated."""
import shutil
import unittest

from tests.support import samples
from tests.support.examination import mains_result, rusts_result
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example

INFECTED_CONFIG = "postcss.config.mjs"


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class FindingsAreDatedAsMainDatesThem(GitSandbox):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tool = built_example("saw-engine", "examine_probe")

    def setUp(self):
        super().setUp()
        self.home = str(self.owned(self.root / "home"))
        self.repo = self.new_repo("project")

    def both(self, repo=None) -> dict:
        """Examine a repository with dates, with main and with the engine, and require the same
        result. Takes the repository. Returns main's result."""
        repo = repo or self.repo
        main = mains_result(repo, None, self.home, dated=True)
        self.assertEqual(main, rusts_result(self.tool, repo, None, self.home, dated=True))
        return main

    def dated(self, result: dict) -> list:
        return [finding["went_in"] for finding in result["findings"] if finding.get("went_in")]

    def test_findings_in_committed_files_get_the_commit_that_added_them(self):
        self.write(self.repo, "README.md", "readme\n")
        self.commit(self.repo, "init")
        samples.write_infected_project(self.repo)
        self.commit(self.repo, "infected")
        self.write(self.repo, "README.md", "readme, changed later\n")
        self.commit(self.repo, "later")
        main = self.both()
        self.assertTrue(self.dated(main))

    def test_files_changed_since_the_last_commit_are_named_undated(self):
        samples.write_infected_project(self.repo)
        self.commit(self.repo, "infected")
        config = self.repo / INFECTED_CONFIG
        config.write_text(config.read_text() + "\n// changed\n")
        main = self.both()
        self.assertTrue(any("differ from the last commit" in note for note in main["notes"]))

    def test_a_file_checked_out_with_windows_line_endings_counts_as_committed(self):
        samples.write_infected_project(self.repo)
        self.commit(self.repo, "infected")
        config = self.repo / INFECTED_CONFIG
        config.write_bytes(config.read_bytes().replace(b"\n", b"\r\n"))
        self.both()

    def test_a_shallow_clone_says_its_findings_have_no_date(self):
        samples.write_infected_project(self.repo)
        self.commit(self.repo, "infected")
        self.write(self.repo, "README.md", "second\n")
        self.commit(self.repo, "second")
        shallow = self.owned(self.root / "shallow")
        self.git(self.root, "clone", "-q", "--depth", "1", f"file://{self.repo}", str(shallow))
        main = self.both(shallow)
        self.assertTrue(any("the clone is shallow" in note for note in main["notes"]))


if __name__ == "__main__":
    unittest.main()
