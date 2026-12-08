#!/usr/bin/env python3
"""Each merge or rebase setting, in the folder's configuration and then in the operator's own, runs
both ways: plain git and saw's check and apply leave the same folder."""
from __future__ import annotations

import os
import unittest
from unittest import mock

from stayawake.bots.security import govern
from tests.bots.security.test_govern_leaves_the_folder_as_git_does import _BothWays


class _InEachConfiguration(_BothWays):
    """Runs a command both ways with a setting in the folder's configuration, then in the operator's."""

    def assert_followed(self, key: str, value: str, *args: str, git_finished: bool = True) -> None:
        with self.subTest(configuration="folder"):
            self.git(self.open, "config", key, value)
            try:
                self._brought_in(*args, git_finished=git_finished)
            finally:
                self.git(self.open, "config", "--unset", key)
        with self.subTest(configuration="operator"):
            settings = self.root / "operator.gitconfig"
            section, _, name = key.partition(".")
            settings.write_text(f"[{section}]\n\t{name} = {value}\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(settings)}):
                self._brought_in(*args, git_finished=git_finished)


class AMergeThatCouldFastForward(_InEachConfiguration):

    def test_merge_ff_false_makes_a_merge_commit(self):
        self.assert_followed("merge.ff", "false", "merge", "--no-edit", "origin/main")


class AMergeThatStopsForConflicts(_InEachConfiguration):

    def arrange(self) -> None:
        self.write(self.upstream, "kept.txt", "theirs\n")
        self.commit(self.upstream, "upstream edits kept")
        self.write(self.open, "kept.txt", "mine\n")
        self.commit(self.open, "mine")

    def test_merge_conflictstyle_writes_the_markers_git_writes(self):
        for style in ("diff3", "zdiff3"):
            with self.subTest(style=style):
                self.assert_followed("merge.conflictStyle", style, "merge", "--no-edit", "origin/main",
                                     git_finished=False)


class ARebaseOverUncommittedWork(_InEachConfiguration):

    def arrange(self) -> None:
        self.write(self.open, "local.txt", "local\n")
        self.commit(self.open, "local work")
        self.write(self.open, "local.txt", "local, not committed\n")

    def test_rebase_autostash_stashes_around_the_rebase(self):
        self.assert_followed("rebase.autoStash", "true", "rebase", "origin/main")


class AMergeOverUncommittedWork(_InEachConfiguration):

    def arrange(self) -> None:
        self.write(self.upstream, "story.txt", "one\ntwo\nthree\nfour\nfive\n")
        self.commit(self.upstream, "upstream adds story")
        self.git(self.open, "pull", "-q", "--ff-only")
        self.write(self.upstream, "story.txt", "ONE\ntwo\nthree\nfour\nfive\n")
        self.commit(self.upstream, "upstream edits the first line")
        self.write(self.open, "story.txt", "one\ntwo\nthree\nfour\nFIVE\n")

    def test_merge_autostash_stashes_around_the_merge(self):
        self.assert_followed("merge.autoStash", "true", "merge", "--no-edit", "origin/main")


class ARebaseOfStackedBranches(_InEachConfiguration):

    def arrange(self) -> None:
        self.git(self.open, "checkout", "-q", "-b", "part1")
        self.write(self.open, "part1.txt", "one\n")
        self.commit(self.open, "part one")
        self.git(self.open, "checkout", "-q", "-b", "part2")
        self.write(self.open, "part2.txt", "two\n")
        self.commit(self.open, "part two")

    def test_rebase_updaterefs_moves_the_branches_it_rebases(self):
        self.assert_followed("rebase.updateRefs", "true", "rebase", "origin/main")

    def test_rebase_updaterefs_leaves_a_branch_another_worktree_has_checked_out(self):
        self.git(self.open, "worktree", "add", "-q", str(self.root / "part1-worktree"), "part1")
        self.assert_followed("rebase.updateRefs", "true", "rebase", "origin/main")
        self.assert_followed("rebase.updateRefs", "false", "rebase", "--update-refs", "origin/main")

    def test_a_command_that_moves_a_branch_another_worktree_has_checked_out_is_asked_about(self):
        self.git(self.open, "worktree", "add", "-q", str(self.root / "part1-worktree"), "part1")
        for args in (["update-ref", "refs/heads/part1", "origin/main"], ["branch", "-f", "part1", "origin/main"]):
            with self.subTest(args=args):
                ran = self._both(*args)
                self.assertIn("run-as-typed", (ran.answer.get("decision") or {}).get("choices", []), ran.answer)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root reads a file whatever its mode")
    def test_a_worktree_whose_head_cannot_be_read_is_asked_about(self):
        self.git(self.open, "worktree", "add", "-q", str(self.root / "part1-worktree"), "part1")
        self.git(self.open, "config", "rebase.updateRefs", "true")
        head = self.open / ".git" / "worktrees" / "part1-worktree" / "HEAD"
        head.chmod(0)
        self.addCleanup(head.chmod, 0o644)
        answer, _code = govern.prepare(str(self.open), str(self.root / "holding"), "git", ["rebase", "origin/main"])
        self.assertIn("run-as-typed", (answer.get("decision") or {}).get("choices", []), answer)
