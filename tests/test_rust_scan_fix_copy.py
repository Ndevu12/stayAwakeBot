"""The engine's scan of a fix copy planned with its repository and revision matches main's scan of its worktree, the
evil merge among the findings. A plain-folder scan of the copy names no evil merge on either side."""
import os
import shutil
import unittest

from tests.support import samples
from tests.support.examination import EXAMINED
from tests.support.git_history_cases import CHARCODE_LOADER
from tests.support.git_history_repos import merge_sides
from tests.support.gitrepo import GitSandbox
from tests.support.local_scans import mains_scans, rusts_scans
from tests.support.rust_probe import built_example

_WITH_HISTORY = (*EXAMINED, "git-history")


def _merges(result: dict) -> list:
    """List the merge commits a result names as bringing in a payload. Gives their ids."""
    return [finding.get("commit_sha") for finding in result["findings"] if finding.get("vector") == "evil-merge"]


def _without_refs(findings: list) -> list:
    """Leave out the branches each finding names as holding its commit. Gives the findings."""
    return [{key: value for key, value in finding.items() if key != "refs"} for finding in findings]


def _as_the_rebuild_words_it(result: dict) -> dict:
    """Write main's result in the rebuild's words for an evil merge that added lines to a file a side had (#2081).
    Gives the result."""
    for finding in result["findings"]:
        if finding.get("vector") == "evil-merge":
            finding["evidence"] = finding["evidence"].replace(
                "1 file(s) this merge added that neither side had; ", "1 file(s) where this merge added lines neither side had; ", 1)
    return result


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class AFixCopyIsScannedAsMainScansItsWorktree(GitSandbox):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tool = built_example("saw-engine", "scan_local_probe")

    def setUp(self):
        super().setUp()
        self.home = self.owned(self.root / "home")
        self.home.mkdir()

    def both_scans(self, repo, revision: str, *, history: bool = False, dated: bool = False, after_main=None,
                   examined: tuple = _WITH_HISTORY) -> tuple:
        """Scan a fix copy of a repository at a revision twice: with main, through the worktree its fix makes, and
        with the engine, through a plain copy planned with the repository and revision. Gives both results."""
        copy = self.root / "fix-copy"
        self.git(repo, "worktree", "add", "-q", "-b", "saw/fix", str(copy), revision)
        [main] = mains_scans([str(copy)], str(self.home), examined=examined, history=history, dated=dated)
        (copy / ".git").unlink()
        self.git(repo, "worktree", "prune")
        if after_main is not None:
            after_main()
        fix_copy = {"copy": str(copy), "repository": str(repo), "revision": revision}
        [rust] = rusts_scans(self.tool, [], str(self.home), examined=examined, history=history, dated=dated,
                             fix_copy=fix_copy)
        return _as_the_rebuild_words_it(main), rust

    def evil_merge_repository(self, name: str = "loader"):
        """Build a repository whose last merge brought in a loader neither side had. Gives it."""
        return merge_sides(self, name, {"x.js": "var ok = 1;\n"}, {"b.txt": "b\n"}, {},
                           {"x.js": "var ok = 1;\n" + CHARCODE_LOADER})

    def test_an_evil_merge_in_the_repository_is_found_in_its_copy_as_main_finds_it(self):
        repo = self.evil_merge_repository()
        merge = self.git(repo, "rev-parse", "HEAD").strip()

        main, rust = self.both_scans(repo, "main")

        self.assertEqual(_merges(main), [merge])
        self.assertEqual(main, rust)

    def test_a_hook_the_repository_runs_is_found_in_its_copy_as_main_finds_it(self):
        repo = self.new_repo("hooked")
        self.write(repo, "README.md", "readme\n")
        self.commit(repo, "start")
        self.write(repo, ".git/hooks/pre-commit", samples.marked_loader("id"))
        (repo / ".git" / "hooks" / "pre-commit").chmod(0o755)

        main, rust = self.both_scans(repo, "main")

        self.assertTrue(main["findings"])
        self.assertEqual(main, rust)

    def test_the_history_and_dates_of_a_revision_behind_head_are_read_as_main_reads_them(self):
        repo = self.new_repo("behind")
        samples.write_infected_project(repo / "app")
        self.commit(repo, "infected")
        self.git(repo, "branch", "base")
        self.write(repo, "later/index.js", samples.loader_line() + "\n")
        self.commit(repo, "a payload only HEAD's history holds")

        main, rust = self.both_scans(repo, "base", history=True, dated=True, examined=EXAMINED)

        self.assertTrue(any(finding.get("went_in") for finding in main["findings"]))
        self.assertEqual(main, rust)

    def test_the_merges_of_a_revision_no_branch_reaches_are_listed_as_main_lists_them(self):
        """Main's scan runs while its fix branch and `main` hold the merge and the engine's after neither does. The
        branches each scan names as holding it are left out of the comparison."""
        repo = self.evil_merge_repository("unreached")
        merge = self.git(repo, "rev-parse", "HEAD").strip()

        def leave_the_merge_unreached():
            self.git(repo, "reset", "-q", "--hard", "HEAD~1")
            self.git(repo, "branch", "-q", "-D", "saw/fix")

        main, rust = self.both_scans(repo, merge, after_main=leave_the_merge_unreached)

        self.assertEqual(_merges(main), [merge])
        self.assertEqual(_without_refs(main["findings"]), _without_refs(rust["findings"]))

    def test_a_plain_folder_copy_misses_the_evil_merge_on_both_sides(self):
        repo = merge_sides(self, "loader", {"x.js": "var ok = 1;\n"}, {"b.txt": "b\n"}, {},
                           {"x.js": "var ok = 1;\n" + CHARCODE_LOADER})
        copy = self.root / "plain-copy"
        self.git(repo, "worktree", "add", "-q", "--detach", str(copy), "main")
        (copy / ".git").unlink()
        self.git(repo, "worktree", "prune")

        [main] = mains_scans([str(copy)], str(self.home), examined=_WITH_HISTORY)

        self.assertEqual(main, rusts_scans(self.tool, [str(copy)], str(self.home), examined=_WITH_HISTORY)[0])
        self.assertEqual(_merges(main), [])


if __name__ == "__main__":
    unittest.main()
