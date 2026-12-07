#!/usr/bin/env python3
"""A scan that leaves merge commits unchecked never reads as complete: the result names how many."""
from __future__ import annotations

import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import pr, scanner
from stayawake.bots.security.matchers import git_history
from stayawake.bots.security.models import Finding, ScanResult, Severity
from stayawake.bots.security.pr import amend
from stayawake.bots.security.pr.fix_verdict import Grade
from stayawake.bots.security.pr.outcome import AmendOutcome, Cause
from stayawake.bots.security.remediation import Change, installed, live
from stayawake.bots.security.resolution import REPOSITORY, LocalTarget
from stayawake.bots.security.scanner import scan_target
from stayawake.bots.security import kept_copies
from stayawake.bots.security.service import run
from stayawake.bots.security.signatures import load_signatures
from stayawake.bots.security.targets import LocalRepoTarget, ScanOptions
from stayawake.lib.adapters.github_api import ApiRead
from stayawake.utils import parallel
from tests.bots.security.test_fix_reaches_the_live_checkout import LOADER, PAYLOAD
from tests.bots.security.test_pr import _checkout_reads, _line, _patch_git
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

    def test_a_scan_split_across_workers_says_how_many_too(self):
        repo, _ = self._repository_with_merges(["one", "two", "three"])
        ran = []
        in_process = parallel.run_ordered

        def in_threads(fn, items, *, jobs, backend=parallel.PROCESS, **rest):
            ran.append(fn)
            return in_process(fn, items, jobs=jobs, backend=parallel.THREAD, **rest)

        scope = LocalTarget(Path(repo), None, REPOSITORY, rooted_at_a_repository=True)
        with mock.patch.object(git_history, "MOST_MERGES_CHECKED", 2), \
                mock.patch.object(run.parallel, "run_ordered", in_threads):
            result = run._scan_one_target(scope, "repo", ScanOptions(), load_signatures(), [], 2,
                                          False, {"parallel_min_files": 0})
        self.assertTrue(ran)
        self.assertEqual(result.error, "1 of 3 merge commits were not checked")
        self.assertIsNone(result.error_besides_unchecked_merges)

    def test_a_history_reading_never_calls_stored_versions_unread_for_unchecked_merges(self):
        repo, _ = self._repository_with_merges(["one", "two", "three"])
        result = ScanResult(target="repo", source="local")
        with mock.patch.object(git_history, "MOST_MERGES_CHECKED", 2):
            scanner.attach_history_note(result, str(repo), ScanOptions(history=True), load_signatures(), [])
        self.assertTrue(result.notes)
        self.assertFalse(any("could not be read at all" in note for note in result.notes), result.notes)

    def test_the_checkout_is_still_cleared_when_merges_are_left_unchecked(self):
        repo, _ = self._repository_with_merges(["one", "two", "three"])
        self.write(repo, PAYLOAD, LOADER)
        self.write(repo, f"{installed.INSTALLED_DIR}/left-pad/index.js", "module.exports = 1;\n")
        with mock.patch.object(git_history, "MOST_MERGES_CHECKED", 2):
            cleared = live.clean_checkout(repo, ScanOptions(), load_signatures(), [])
        self.assertEqual(cleared.scan_error, "")
        self.assertFalse((repo / PAYLOAD).exists(), f"{PAYLOAD} is still in the checkout")
        self.assertFalse((repo / installed.INSTALLED_DIR).exists(), "the installed tree was left")


_LEFT = "1 of 3 merge commits were not checked"


class SawFixPrStillRemovesWhenMergesAreLeftUnchecked(unittest.TestCase):
    def _submit(self, *first_findings):
        """Run `saw fix --pr` over scans that leave merges unchecked. Takes the findings of the first
        scan. Returns the verdict, the removal mock and the pull request mock."""
        infected = ScanResult("owner/repo", "local", list(first_findings), error=_LEFT,
                              merges_left_unchecked=_LEFT)
        clean = ScanResult("owner/repo", "local", [], error=_LEFT, merges_left_unchecked=_LEFT)
        scans = [infected, clean, clean]
        change = Change("strip-payload", "postcss.config.mjs")
        with _patch_git(), _checkout_reads(scans[0]), \
                mock.patch.object(pr.fix, "scan_target",
                                  side_effect=lambda *a, **k: scans.pop(0) if scans else clean), \
                mock.patch.object(pr.remediation, "plan", return_value=[change] if first_findings else []), \
                mock.patch.object(pr.remediation, "apply",
                                  return_value=[change] if first_findings else []) as apply, \
                mock.patch.object(pr.github_api, "list_open_pulls", return_value=[]), \
                mock.patch.object(pr.github_api, "add_labels"), \
                mock.patch.object(pr.github_api, "remove_label"), \
                mock.patch.object(pr.github_api, "create_pull",
                                  return_value=ApiRead(value={"number": 99, "html_url": "u"})) as create:
            verdict = pr.submit_fix_pr(Path("/repo"), object(), {}, [], token="t")
        return verdict, apply, create

    def test_the_fix_is_applied_and_proposed(self):
        finding = Finding("x", "code-loader", Severity.CRITICAL, "postcss.config.mjs", "loader",
                          remediation="strip-appended-payload")
        verdict, apply, create = self._submit(finding)
        apply.assert_called_once()
        create.assert_called_once()
        self.assertIn("opened PR #99", _line(verdict))

    def test_a_fix_that_removed_something_still_names_the_unchecked_merges(self):
        finding = Finding("x", "code-loader", Severity.CRITICAL, "postcss.config.mjs", "loader",
                          remediation="strip-appended-payload")
        verdict, _, _ = self._submit(finding)
        self.assertIs(verdict.grade, Grade.NEEDS_REVIEW)
        self.assertIn(f"{_LEFT}, so your history is not called clean", _line(verdict))

    def test_nothing_to_fix_still_names_the_unchecked_merges(self):
        verdict, apply, create = self._submit()
        create.assert_not_called()
        self.assertNotIn("scan did not finish", _line(verdict))
        self.assertIs(verdict.grade, Grade.NEEDS_REVIEW)
        self.assertIn(f"{_LEFT}, so your history is not called clean", _line(verdict))


class AmendNamesTheUncheckedMerges(unittest.TestCase):
    def test_the_outcome_carries_the_unchecked_merges_and_needs_review(self):
        def history_outcome(*args, found, **kwargs):
            found.merges_left_unchecked = _LEFT
            return AmendOutcome("o/r", False)

        with mock.patch.object(amend, "_history_outcome", side_effect=history_outcome):
            outcome = amend.amend_outcome(Path("/repo"), "o/r", ScanOptions(), {}, [], "t")
        self.assertIn(Cause.MERGES_LEFT_UNCHECKED, [reason.cause for reason in outcome.reasons])
        self.assertTrue(outcome.needs_review)


class RemediationBlocker(unittest.TestCase):
    def test_merges_left_unchecked_alone_never_block_removal(self):
        left = "1 of 3 merge commits were not checked"
        result = ScanResult(target="t", source="local", error=left, merges_left_unchecked=left)
        self.assertIsNone(result.error_besides_unchecked_merges)

    def test_any_other_error_still_blocks_removal(self):
        left = "1 of 3 merge commits were not checked"
        both = ScanResult(target="t", source="local", error=f"1 path(s) unreadable: a.js; {left}",
                          merges_left_unchecked=left)
        self.assertEqual(both.error_besides_unchecked_merges, both.error)
        failed = ScanResult(target="t", source="local", error="scan worker failed: OSError")
        self.assertEqual(failed.error_besides_unchecked_merges, "scan worker failed: OSError")

    def test_a_result_with_no_error_has_no_blocker(self):
        self.assertIsNone(ScanResult(target="t", source="local").error_besides_unchecked_merges)

    def test_a_later_reason_is_kept_beside_unchecked_merges(self):
        result = ScanResult(target="t", source="local", error=_LEFT, merges_left_unchecked=_LEFT)
        result.keep_first_error("a.js could not be read")
        self.assertEqual(result.error, f"a.js could not be read; {_LEFT}")
        self.assertEqual(result.error_besides_unchecked_merges, result.error)

    def test_an_earlier_reason_still_wins_over_a_later_one(self):
        result = ScanResult(target="t", source="local", error="first")
        result.keep_first_error("second")
        self.assertEqual(result.error, "first")

    def test_kept_copies_git_cannot_list_still_block_removal_past_unchecked_merges(self):
        result = ScanResult(target="t", source="local", error=_LEFT, merges_left_unchecked=_LEFT)
        with mock.patch.object(kept_copies, "proven", return_value=None):
            scanner._grade_kept_copies(result, Path("/repo"))
        self.assertIsNotNone(result.error_besides_unchecked_merges)
        self.assertIn(_LEFT, result.error)


if __name__ == "__main__":
    unittest.main()
