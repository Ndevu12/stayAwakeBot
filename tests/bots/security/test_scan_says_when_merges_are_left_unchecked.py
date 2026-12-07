#!/usr/bin/env python3
"""A scan that leaves merge commits unchecked never reads as complete: the result names how many."""
from __future__ import annotations

import unittest
from unittest import mock

from stayawake.bots.security.matchers import git_history
from stayawake.bots.security.scanner import scan_target
from stayawake.bots.security.signatures import load_signatures
from stayawake.bots.security.targets import LocalRepoTarget, ScanOptions
from tests.support.gitrepo import GitSandbox


class ScanSaysWhenMergesAreLeftUnchecked(GitSandbox):
    def _repository_with_merges(self, branches, *, forged_first=False):
        """Build a repository whose history holds one merge per branch name, oldest first. Takes the
        branch names and whether the oldest merge also writes a file neither parent has. Returns the
        repository and the merges, oldest first."""
        repo = self.new_repo()
        self.write(repo, "README.md", "readme\n")
        self.commit(repo, "init")
        merges = []
        for index, branch in enumerate(branches):
            self.git(repo, "checkout", "-q", "-b", branch)
            self.write(repo, f"{branch}.js", f"{branch}\n")
            self.commit(repo, f"{branch} work")
            self.git(repo, "checkout", "-q", "main")
            self.write(repo, f"main-{branch}.js", "main\n")
            self.commit(repo, f"main work beside {branch}")
            self.git(repo, "merge", "--no-ff", "--no-commit", "-q", branch)
            if forged_first and index == 0:
                self.write(repo, "payload.js", "PAYLOAD\n")
            merges.append(self.commit(repo, f"Merge branch '{branch}'"))
        return repo, merges

    def _scan(self, repo, *, most_checked, named=None):
        with mock.patch.object(git_history, "MOST_MERGES_CHECKED", most_checked), \
                LocalRepoTarget(str(repo), "repo", ScanOptions()) as target:
            if named is not None:
                target.merge_scope = list(named)
            return scan_target(target, load_signatures(), [])

    def test_merges_past_the_limit_leave_the_scan_errored_and_say_how_many(self):
        repo, _ = self._repository_with_merges(["one", "two", "three"])
        result = self._scan(repo, most_checked=2)
        self.assertIsNotNone(result.error)
        self.assertIn("1 of 3 merge commits were not checked", result.error)

    def test_merges_within_the_limit_leave_no_read_error(self):
        repo, _ = self._repository_with_merges(["one", "two", "three"])
        self.assertIsNone(self._scan(repo, most_checked=3).error)

    def test_a_forged_merge_past_the_limit_never_reads_as_clean(self):
        repo, _ = self._repository_with_merges(["forged", "later"], forged_first=True)
        everything = self._scan(repo, most_checked=2)
        self.assertTrue(any(f.category == "evil-merge" for f in everything.findings))
        partial = self._scan(repo, most_checked=1)
        self.assertFalse(any(f.category == "evil-merge" for f in partial.findings))
        self.assertIsNotNone(partial.error)
        self.assertIn("1 of 2 merge commits were not checked", partial.error)

    def test_named_merges_past_the_limit_are_reported_too(self):
        repo, merges = self._repository_with_merges(["one", "two"])
        result = self._scan(repo, most_checked=1, named=merges)
        self.assertIsNotNone(result.error)
        self.assertIn("1 of 2 merge commits were not checked", result.error)


if __name__ == "__main__":
    unittest.main()
