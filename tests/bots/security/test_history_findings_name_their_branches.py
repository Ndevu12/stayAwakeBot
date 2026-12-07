#!/usr/bin/env python3
"""A finding in history names the branches that carry it, says when only saw's own fix branches
do and names `saw discard` for them, and `saw fix --pr` names a fix branch it left behind."""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import pr
from stayawake.bots.security.models import Finding, ScanReport, ScanResult, Severity
from stayawake.bots.security.pr.branches import (choose_fix_branch, is_fix_branch,
                                                 passed_over_fix_branches)
from stayawake.bots.security.scanner import scan_target
from stayawake.bots.security.signatures import load_signatures
from stayawake.bots.security.sinks.json_sink import JsonSink
from stayawake.bots.security.sinks.render import render_markdown, render_terminal
from stayawake.bots.security.targets import LocalRepoTarget, ScanOptions
from tests.bots.security import test_pr
from tests.support.gitrepo import GitSandbox

MERGE_SIGNATURES = {"git-history": [s for s in load_signatures()["git-history"]
                                    if s["id"].startswith("evil-merge")]}
DISCARD = "saw discard --branch"


def _without_refs(finding) -> dict:
    return {k: v for k, v in finding.to_dict().items() if k != "refs"}


class AFindingInHistory(GitSandbox):
    def _scan(self, repo: Path):
        result = scan_target(LocalRepoTarget(repo, str(repo), ScanOptions()), MERGE_SIGNATURES, [])
        merges = [f for f in result.findings if f.commit_sha]
        self.assertTrue(merges, "the forged merge was not found")
        return result, merges

    def _reports(self, result) -> tuple[str, str]:
        payload = ScanReport(generated_at="now", results=[result]).to_payload()
        return render_terminal(payload), render_markdown(payload)

    def _moved_off_the_base(self, branch: str, *, fetched: bool = False) -> tuple[Path, str]:
        """Build a forged merge on main, keep it on `branch`, and restore main to its first parent."""
        repo, merge = self.evil_merge_repo()
        self.git(repo, "branch", branch, merge)
        if fetched:
            self.git(repo, "update-ref", f"refs/remotes/origin/{branch}", merge)
        self.git(repo, "reset", "-q", "--hard", f"{merge}^1")
        self.git(repo, "branch", "-q", "-D", "side")
        return repo, merge

    def test_a_merge_on_main_and_dev_names_both(self):
        repo, merge = self.evil_merge_repo()
        self.git(repo, "branch", "dev", merge)
        result, merges = self._scan(repo)
        self.assertEqual({tuple(f.refs) for f in merges}, {("dev", "main")})
        terminal, markdown = self._reports(result)
        self.assertIn("on: dev, main", terminal)
        self.assertIn("on: `dev`, `main`", markdown)
        self.assertNotIn("only on", terminal + markdown)
        self.assertNotIn(DISCARD, terminal + markdown)

    def test_a_merge_only_on_a_saw_fix_branch_says_so_and_names_discard(self):
        repo, _ = self._moved_off_the_base("security/auto-clean-main", fetched=True)
        result, merges = self._scan(repo)
        self.assertEqual({tuple(f.refs) for f in merges},
                         {("security/auto-clean-main", "origin/security/auto-clean-main")})
        terminal, markdown = self._reports(result)
        self.assertIn("only on: security/auto-clean-main, origin/security/auto-clean-main", terminal)
        self.assertIn(f"`{DISCARD} {repo}`", terminal)
        self.assertIn("only on: `security/auto-clean-main`", markdown)
        self.assertIn(DISCARD, markdown)

    def test_a_numbered_saw_fix_branch_is_saws_own(self):
        repo, _ = self._moved_off_the_base("security/auto-clean-main-2")
        terminal, _ = self._reports(self._scan(repo)[0])
        self.assertIn("only on: security/auto-clean-main-2", terminal)

    def test_a_human_branch_under_security_is_not_called_saws(self):
        repo, _ = self._moved_off_the_base("security/other")
        result, merges = self._scan(repo)
        self.assertEqual({tuple(f.refs) for f in merges}, {("security/other",)})
        terminal, markdown = self._reports(result)
        self.assertIn("on: security/other", terminal)
        self.assertNotIn("only on", terminal + markdown)
        self.assertNotIn(DISCARD, terminal + markdown)

    def test_the_json_finding_carries_the_branches(self):
        repo, merge = self.evil_merge_repo()
        result, _ = self._scan(repo)
        with mock.patch("sys.stdout") as out:
            JsonSink().emit(ScanReport(generated_at="now", results=[result]))
        document = json.loads("".join(call.args[0] for call in out.write.call_args_list))
        found = [f for f in document["results"][0]["findings"] if f["commit_sha"] == merge]
        self.assertTrue(found)
        self.assertEqual([f["refs"] for f in found], [["main"]] * len(found))

    def test_the_verdict_and_findings_are_the_same_with_or_without_the_branches(self):
        repo, _ = self._moved_off_the_base("security/auto-clean-main")
        named, _ = self._scan(repo)
        with mock.patch("stayawake.bots.security.matchers.git_history.refs_containing",
                        return_value=None):
            unnamed, _ = self._scan(repo)
        self.assertEqual(named.verdict, unnamed.verdict)
        self.assertTrue(all(f.refs for f in named.findings))
        self.assertEqual([_without_refs(f) for f in named.findings],
                         [_without_refs(f) for f in unnamed.findings])


class SawsOwnFixBranchNames(unittest.TestCase):
    def test_saws_names_local_or_on_origin_are_its_own(self):
        for name in ("security/auto-clean", "security/auto-clean-main", "security/auto-clean-feature-x",
                     "origin/security/auto-clean-main-2", "origin/security/auto-clean"):
            with self.subTest(name=name):
                self.assertTrue(is_fix_branch(name))

    def test_other_names_are_not(self):
        for name in ("main", "security/other", "security/auto-cleanup", "security/auto-clean-",
                     "security/auto-clean-main/wip", "upstream/security/auto-clean-main"):
            with self.subTest(name=name):
                self.assertFalse(is_fix_branch(name))


class AFindingOutsideHistory(unittest.TestCase):
    def test_a_finding_with_no_branches_adds_no_line(self):
        finding = Finding("x", "code-loader", Severity.CRITICAL, "a.js", "loader")
        payload = ScanReport(generated_at="now",
                             results=[ScanResult("repo", "local", [finding])]).to_payload()
        self.assertNotIn("on: ", render_terminal(payload))
        self.assertEqual(payload["results"][0]["findings"][0]["refs"], ())


class FixOutcomeNamesTheBranchItLeft(unittest.TestCase):
    _LOADER = test_pr.TestPartialFix._LOADER

    def _submit(self, *, stale: tuple[str, ...] = (), opened: bool = True) -> str:
        """Run `saw fix --pr` where origin already holds the `stale` fix branches, none of which
        the base can fast-forward to, and the pull request API answers or not."""
        def fast_forwardable(repo, ref, baseref):
            return ref.removeprefix("origin/") not in stale

        with mock.patch.object(pr.gitutil, "ancestry", fast_forwardable):
            run = test_pr.TestPartialFix._run(
                self, residual=[self._LOADER],
                create_pull_result={"number": 42, "html_url": "u"} if opened else None)
        return run.outcome

    def test_a_branch_pushed_with_no_pull_request_is_named_with_discard(self):
        outcome = self._submit(opened=False)
        self.assertIn("'security/auto-clean-main' stays on owner/repo with no pull request", outcome)
        self.assertIn(f"`{DISCARD} --remote owner/repo`", outcome)

    def test_an_opened_pull_request_names_no_discard(self):
        outcome = self._submit()
        self.assertIn("opened", outcome)
        self.assertNotIn(DISCARD, outcome)

    def test_a_passed_over_fix_branch_is_named_with_discard(self):
        outcome = self._submit(stale=("security/auto-clean-main",))
        self.assertIn("'security/auto-clean-main' no longer fits 'main', so the fix went to "
                      "'security/auto-clean-main-2'", outcome)
        self.assertIn(f"`{DISCARD} --remote owner/repo`", outcome)

    def test_every_passed_over_sibling_is_named_in_order(self):
        stale = {"security/auto-clean-main", "security/auto-clean-main-2"}
        chosen = choose_fix_branch("main", exists=lambda n: True,
                                   fast_forwardable=lambda n: n not in stale)
        self.assertEqual(chosen, "security/auto-clean-main-3")
        self.assertEqual(passed_over_fix_branches("main", chosen),
                         ["security/auto-clean-main", "security/auto-clean-main-2"])
        self.assertEqual(passed_over_fix_branches("main", "security/auto-clean-main"), [])


if __name__ == "__main__":
    unittest.main()
