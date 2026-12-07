#!/usr/bin/env python3
"""Each command runs on two copies of one checkout: plain git in one, saw's check and apply in the
other. Whatever git leaves, a finished command, an operation left in progress or a command git
refuses, the folder saw writes ends exactly as git leaves it: branch, HEAD, index, files and every
file git keeps for an operation in progress."""
from __future__ import annotations

import itertools
import os
import shutil
import subprocess
from pathlib import Path
from unittest import mock

from stayawake.bots.security import govern
from stayawake.lib.git import in_progress, owned
from stayawake.utils import exitcodes
from tests.bots.security.test_govern_replays_a_tracking_checkout import _TrackingCheckout
from tests.support import samples

_PAYLOAD = "var _0x=[String.%s(127)];eval(_0x.join(\"\"));\n" % samples.FROM_CHAR_CODE
_SCAN = "stayawake.bots.security.govern._scan_arrived"
_KEPT_FOR_AN_OPERATION = ("MERGE_HEAD", "MERGE_MSG", "MERGE_MODE", "AUTO_MERGE", "SQUASH_MSG", "CHERRY_PICK_HEAD",
                          "REVERT_HEAD", "REBASE_HEAD")
_KEPT_IN_FOLDERS = ("rebase-merge", "rebase-apply", "sequencer")


def _suspicious() -> dict:
    return {"generated_at": "t", "results": [{"target": "x", "verdict": "suspicious", "findings": [],
                                               "advisories": [], "notes": []}]}


class _Ran:
    """One command run both ways: what plain git did, saw's answers and the two folders."""

    def __init__(self, plain, answer, code, applied, mine, theirs, into):
        self.plain, self.answer, self.code, self.applied = plain, answer, code, applied
        self.mine, self.theirs, self.into = mine, theirs, into


class _BothWays(_TrackingCheckout):
    """A checkout tracking an upstream, run both ways from copies of it."""

    def setUp(self):
        super().setUp()
        self._copies = itertools.count()
        self.arrange()
        for key, value in (("maintenance.auto", "false"), ("gc.auto", "0")):
            self.git(self.open, "config", key, value)
        self.git(self.open, "fetch", "-q")

    def arrange(self) -> None:
        """Build the checkout the commands run on."""

    def _copy(self, name: str) -> Path:
        copy = self.owned(self.root / name)
        shutil.copytree(self.open, copy, symlinks=True)
        return copy

    def _both(self, *args: str) -> _Ran:
        number = next(self._copies)
        mine, theirs = self._copy(f"saw-{number}"), self._copy(f"git-{number}")
        plain = self.git_may_fail(theirs, *args)
        into = self.root / f"holding-{number}"
        answer, code = govern.prepare(str(mine), str(into), "git", list(args))
        applied = None
        if answer.get("state_id") and "decision" not in answer:
            applied = govern.apply(str(mine), str(into))
        return _Ran(plain, answer, code, applied, mine, theirs, into)

    def _again(self, ran: _Ran, *args: str) -> None:
        self.git_may_fail(ran.theirs, *args)
        into = ran.into.with_name(ran.into.name + "-again")
        answer, _code = govern.prepare(str(ran.mine), str(into), "git", list(args))
        self.assertNotIn("decision", answer, answer)
        self.assertTrue(govern.apply(str(ran.mine), str(into))[0]["applied"])

    def _folder(self, repo: Path) -> dict:
        def asked(*args: str) -> str:
            return self.git_may_fail(repo, *args).stdout

        git_dir = repo / ".git"
        kept = {name: (git_dir / name).read_bytes() for name in _KEPT_FOR_AN_OPERATION if (git_dir / name).is_file()}
        for folder in _KEPT_IN_FOLDERS:
            for path in sorted((git_dir / folder).rglob("*")):
                if path.is_file():
                    kept[str(path.relative_to(git_dir))] = path.read_bytes()
        files = {str(path.relative_to(repo)): path.read_bytes() for path in sorted(repo.rglob("*"))
                 if path.is_file() and ".git" not in path.relative_to(repo).parts}
        parents = asked("rev-list", "--parents", "-n", "1", "HEAD").split()[1:]
        return {"HEAD": asked("symbolic-ref", "-q", "HEAD").strip() or "detached",
                "tree": asked("rev-parse", "HEAD^{tree}").strip(),
                "parents": [asked("rev-parse", f"{parent}^{{tree}}").strip() for parent in parents],
                "message": asked("log", "-1", "--format=%B"),
                "author": asked("log", "-1", "--format=%an <%ae>"),
                "branches": asked("for-each-ref", "--format=%(refname) %(tree)", "refs/heads"),
                "index": asked("ls-files", "-s"),
                "files": files,
                "kept for the operation": kept,
                "stashed": asked("stash", "list", "--format=%T")}

    def _as_git_leaves_it(self, ran: _Ran) -> None:
        self.assertEqual(self._folder(ran.mine), self._folder(ran.theirs))

    def _brought_in(self, *args: str, git_finished: bool) -> _Ran:
        ran = self._both(*args)
        self.assertEqual(ran.plain.returncode == 0, git_finished, ran.plain.stderr)
        self.assertNotIn("decision", ran.answer, ran.answer)
        self.assertIsNotNone(ran.applied, ran.answer)
        body, code = ran.applied
        self.assertTrue(body["applied"], body)
        self.assertEqual(code, exitcodes.CLEAN if git_finished else exitcodes.INCOMPLETE, body)
        self._as_git_leaves_it(ran)
        return ran

    def _held(self, *args: str) -> _Ran:
        before = self._folder(self.open)
        ran = self._both(*args)
        self.assertEqual(ran.code, exitcodes.FINDINGS, ran.answer)
        self.assertEqual(ran.answer["scan"]["results"][0]["verdict"], "infected", ran.answer)
        self.assertNotIn("run-as-typed", (ran.answer.get("decision") or {}).get("choices", []), ran.answer)
        self.assertFalse(govern.apply(str(ran.mine), str(ran.into))[0]["applied"])
        self.assertEqual(self._folder(ran.mine), before)
        return ran


class _Divergent(_BothWays):
    """A folder that committed local.txt, an upstream that added new.txt and a topic branch two
    commits ahead."""

    def arrange(self) -> None:
        self.git(self.open, "checkout", "-q", "-b", "topic")
        self.write(self.open, "topic.txt", "topic\n")
        self.commit(self.open, "topic work")
        self.write(self.open, "more.txt", "more\n")
        self.commit(self.open, "more topic work")
        self.git(self.open, "checkout", "-q", "main")
        self.write(self.open, "local.txt", "local\n")
        self.commit(self.open, "local work")


class _Conflicting(_BothWays):
    """A folder and an upstream that each changed kept.txt, the folder in two commits."""

    def arrange(self) -> None:
        self.write(self.upstream, "kept.txt", "theirs\n")
        self.commit(self.upstream, "upstream edits kept")
        self.write(self.open, "kept.txt", "mine\n")
        self.commit(self.open, "mine")
        self.write(self.open, "kept.txt", "mine again\n")
        self.commit(self.open, "mine again")


class EverydayCommandsLandAsBefore(_BothWays):

    def _each_lands_as_git_leaves_it(self, commands) -> None:
        for args in commands:
            with self.subTest(args=args):
                ran = self._both(*args)
                self.assertEqual(ran.plain.returncode, 0, ran.plain.stderr)
                self.assertNotIn("decision", ran.answer, ran.answer)
                self.assertTrue(ran.applied and ran.applied[0]["applied"], ran.answer)
                self._as_git_leaves_it(ran)


class EverydayCommandsOnADivergentFolder(_Divergent, EverydayCommandsLandAsBefore):

    def test_each_lands_as_git_leaves_it(self):
        self._each_lands_as_git_leaves_it((
            ["merge", "--no-edit", "origin/main"], ["rebase", "origin/main"], ["cherry-pick", "topic"],
            ["cherry-pick", "topic~1", "topic"], ["revert", "--no-edit", "HEAD"], ["checkout", "topic"],
            ["switch", "topic"], ["switch", "-c", "fresh", "origin/main"], ["reset", "--hard", "origin/main"],
            ["reset", "--soft", "HEAD~1"], ["reset", "HEAD~1"], ["checkout", "origin/main", "--", "new.txt"],
            ["restore", "--source=origin/main", "--staged", "--worktree", "new.txt"]))


class EverydayCommandsOnAFolderBehindItsUpstream(EverydayCommandsLandAsBefore):

    def test_each_lands_as_git_leaves_it(self):
        self._each_lands_as_git_leaves_it((["merge", "origin/main"], ["merge", "--no-commit", "origin/main"]))


class EverydayCommandsOnAFolderWithUncommittedWork(_Divergent, EverydayCommandsLandAsBefore):

    def test_each_lands_as_git_leaves_it(self):
        self.write(self.open, "kept.txt", "not committed\n")
        self._each_lands_as_git_leaves_it((["stash"], ["merge", "--no-edit", "origin/main"]))

    def test_popping_or_applying_a_stash_lands_as_git_leaves_it(self):
        self.write(self.open, "kept.txt", "not committed\n")
        self.git(self.open, "stash", "-q")
        self._each_lands_as_git_leaves_it((["stash", "pop"], ["stash", "apply"]))


class AnOperationGitLeavesInProgress(_Divergent):

    def test_a_merge_that_stops_before_committing_is_brought_in(self):
        for args in (["merge", "--no-commit", "origin/main"], ["merge", "--no-ff", "--no-commit", "origin/main"]):
            with self.subTest(args=args):
                ran = self._brought_in(*args, git_finished=True)
                self.assertIn("MERGE_HEAD", self._folder(ran.mine)["kept for the operation"])
                self.assertIn("`git commit`", ran.applied[0]["next_steps"][0])
                self.assertIn("stopped before committing", ran.answer["output"]["stderr"] + ran.answer["output"]["stdout"])

    def test_a_cherry_pick_that_does_not_commit_is_brought_in_staged(self):
        ran = self._brought_in("cherry-pick", "-n", "topic", git_finished=True)
        self.assertEqual(self._folder(ran.mine)["kept for the operation"]["MERGE_MSG"], b"more topic work\n")
        self.assertIn("`git commit`", ran.applied[0]["next_steps"][0])

    def test_a_revert_that_does_not_commit_is_brought_in(self):
        ran = self._brought_in("revert", "-n", "HEAD", git_finished=True)
        self.assertIn("REVERT_HEAD", self._folder(ran.mine)["kept for the operation"])
        self.assertIn("`git revert --continue`", ran.applied[0]["next_steps"][0])

    def test_a_squash_merge_brings_the_message_git_prepares(self):
        ran = self._brought_in("merge", "--squash", "origin/main", git_finished=True)
        self.assertIn(b"Squashed commit", self._folder(ran.mine)["kept for the operation"]["SQUASH_MSG"])

    def test_aborting_a_merge_brought_in_ends_as_git_leaves_it(self):
        ran = self._brought_in("merge", "--no-commit", "origin/main", git_finished=True)
        self._again(ran, "merge", "--abort")
        self.assertEqual(self._folder(ran.mine)["kept for the operation"], {})
        self._as_git_leaves_it(ran)

    def test_a_suspicious_staged_cherry_pick_is_let_in_exactly_as_checked(self):
        number = next(self._copies)
        mine, theirs = self._copy(f"saw-{number}"), self._copy(f"git-{number}")
        self.git(theirs, "cherry-pick", "-n", "topic")
        into = self.root / "holding-held"
        with mock.patch(_SCAN, return_value=(_suspicious(), exitcodes.CLEAN, [])):
            answer, _code = govern.prepare(str(mine), str(into), "git", ["cherry-pick", "-n", "topic"])
        self.assertIn("let-in", answer["decision"]["choices"], answer)
        accept = answer["decision"]["let_in"][answer["decision"]["let_in"].index("--accept") + 1]
        applied, _code = govern.apply(str(mine), str(into), accept)
        self.assertTrue(applied["applied"], applied)
        self.assertEqual(self._folder(mine), self._folder(theirs))


class AMergeThatStopsBeforeCommittingOnAFolderBehindItsUpstream(_BothWays):

    def test_a_merge_that_would_fast_forward_is_brought_in_stopped_before_committing(self):
        ran = self._brought_in("merge", "--no-ff", "--no-commit", "origin/main", git_finished=True)
        self.assertEqual(self._folder(ran.mine)["kept for the operation"]["MERGE_MODE"], b"no-ff")


class AnOperationThatStopsForConflicts(_Conflicting):

    def test_a_merge_that_stops_is_brought_in_with_what_git_keeps(self):
        for args in (["merge", "origin/main"], ["merge", "--no-commit", "origin/main"]):
            with self.subTest(args=args):
                ran = self._brought_in(*args, git_finished=False)
                self.assertEqual(ran.answer["conflicts"], ["kept.txt"])
                self.assertIn("AUTO_MERGE", self._folder(ran.mine)["kept for the operation"])

    def test_a_rebase_that_stops_is_brought_in_with_what_git_keeps(self):
        ran = self._brought_in("rebase", "origin/main", git_finished=False)
        self.assertIn("AUTO_MERGE", self._folder(ran.mine)["kept for the operation"])

    def test_a_cherry_pick_that_stops_is_brought_in(self):
        ran = self._brought_in("cherry-pick", "origin/main", git_finished=False)
        self.assertEqual(ran.applied[0]["conflicts"], ["kept.txt"])
        self.assertIn("`git cherry-pick --continue`", ran.applied[0]["next_steps"][0])

    def test_a_revert_that_stops_is_brought_in(self):
        ran = self._brought_in("revert", "--no-edit", "HEAD~1", git_finished=False)
        self.assertEqual(ran.applied[0]["conflicts"], ["kept.txt"])
        self.assertIn("`git revert --continue`", ran.applied[0]["next_steps"][0])

    def test_continuing_a_cherry_pick_brought_in_ends_as_git_leaves_it(self):
        ran = self._brought_in("cherry-pick", "origin/main", git_finished=False)
        for folder in (ran.mine, ran.theirs):
            self.write(folder, "kept.txt", "resolved\n")
            self.git(folder, "add", "kept.txt")
        self._again(ran, "cherry-pick", "--continue")
        self.assertEqual(self._folder(ran.mine)["kept for the operation"], {})
        self._as_git_leaves_it(ran)

    def test_a_sequence_of_picks_that_stops_is_checked_and_left_to_you(self):
        ran = self._both("cherry-pick", "origin/main", "origin/main~1")
        self.assertEqual(ran.answer["scan"]["results"][0]["verdict"], "clean", ran.answer)
        self.assertEqual(ran.answer["decision"]["choices"], ["run-as-typed", "leave-unchanged"])
        self.assertFalse(govern.apply(str(ran.mine), str(ran.into))[0]["applied"])
        self.assertEqual(self._folder(ran.mine), self._folder(self.open))


class ACommandGitRefuses(_Divergent):

    def test_it_shows_what_git_said_and_leaves_the_folder_yours_to_decide(self):
        ran = self._both("merge", "--ff-only", "origin/main")
        self.assertEqual(ran.plain.returncode, 128)
        self.assertEqual(ran.code, exitcodes.INCOMPLETE)
        self.assertEqual(ran.answer["refused"], {"exit": 128})
        self.assertEqual(ran.answer["decision"]["choices"], ["run-as-typed", "leave-unchanged"])
        self.assertEqual(ran.answer["output"]["stderr"].strip().splitlines()[-1],
                         ran.plain.stderr.strip().splitlines()[-1])
        self.assertNotIn("state_id", ran.answer)
        self.assertFalse(govern.apply(str(ran.mine), str(ran.into))[0]["applied"])
        self._as_git_leaves_it(ran)

    def test_a_command_in_a_folder_with_a_rebase_under_way_is_still_yours_to_decide(self):
        self.write(self.upstream, "local.txt", "theirs\n")
        self.commit(self.upstream, "upstream adds local.txt")
        self.git(self.open, "fetch", "-q")
        self.git_may_fail(self.open, "rebase", "origin/main")
        self.assertTrue((self.open / ".git" / "rebase-merge").is_dir())
        answer, _code = govern.prepare(str(self.open), str(self.root / "holding-abort"), "git", ["rebase", "--abort"])
        self.assertEqual(answer["decision"]["choices"], ["run-as-typed", "leave-unchanged"], answer)
        self.assertNotIn("refused", answer)


class FindingsInWhatIsLeftInProgressAreHeld(_Divergent):

    def arrange(self) -> None:
        self.write(self.upstream, "loader.js", _PAYLOAD)
        self.commit(self.upstream, "a payload")
        super().arrange()
        self.git(self.open, "checkout", "-q", "topic")
        self.write(self.open, "loader.js", _PAYLOAD)
        self.commit(self.open, "a payload on topic")
        self.git(self.open, "checkout", "-q", "main")

    def test_a_payload_a_merge_brings_before_committing_is_never_written(self):
        self._held("merge", "--no-commit", "origin/main")

    def test_a_payload_a_cherry_pick_stages_is_never_written(self):
        self._held("cherry-pick", "-n", "topic")


class AFindingLeftInASequenceOfPicks(_Conflicting):

    def arrange(self) -> None:
        super().arrange()
        self.write(self.upstream, "loader.js", _PAYLOAD)
        self.commit(self.upstream, "a payload")

    def test_a_payload_in_a_commit_the_sequence_has_yet_to_pick_is_never_written(self):
        ran = self._held("cherry-pick", "origin/main~1", "origin/main")
        self.assertTrue((ran.theirs / ".git" / "sequencer").is_dir())
        self.assertFalse((ran.theirs / "loader.js").exists())


class AFindingOnlyOneSideOfAConflictHolds(_BothWays):
    """An upstream branch whose first commit adds a.js holding the payload and whose second makes it
    clean, and a folder that committed its own a.js."""

    def arrange(self) -> None:
        self.git(self.upstream, "checkout", "-q", "-b", "evil")
        self.write(self.upstream, "a.js", _PAYLOAD)
        self.commit(self.upstream, "a payload")
        self.write(self.upstream, "a.js", "theirs clean\n")
        self.commit(self.upstream, "theirs clean")
        self.git(self.upstream, "checkout", "-q", "main")
        self.write(self.open, "a.js", "mine\n")
        self.commit(self.open, "mine")

    def _only_the_index_holds_the_payload(self, ran: _Ran, stage: str) -> None:
        entry = next(line for line in self.git(ran.theirs, "ls-files", "-s", "a.js").splitlines()
                     if line.endswith(f" {stage}\ta.js"))
        self.assertEqual(self.git(ran.theirs, "cat-file", "blob", entry.split()[1]), _PAYLOAD)
        self.assertNotIn(_PAYLOAD.encode(), (ran.theirs / "a.js").read_bytes())

    def test_a_payload_in_the_base_a_cherry_pick_leaves_in_the_index_is_never_written(self):
        ran = self._held("cherry-pick", "origin/evil")
        self._only_the_index_holds_the_payload(ran, "1")

    def test_a_payload_in_the_commit_a_revert_undoes_is_never_written(self):
        ran = self._held("revert", "--no-edit", "origin/evil~1")
        self._only_the_index_holds_the_payload(ran, "1")

    def test_a_payload_in_the_side_a_staged_cherry_pick_brings_is_never_written(self):
        self._held("cherry-pick", "-n", "origin/evil~1")

    def test_a_payload_in_the_base_a_sequence_of_picks_leaves_in_the_index_is_never_written(self):
        ran = self._held("cherry-pick", "origin/evil", "origin/main")
        self.assertTrue((ran.theirs / ".git" / "sequencer").is_dir())
        self._only_the_index_holds_the_payload(ran, "1")

    def test_a_payload_git_merges_as_binary_and_leaves_only_in_the_index_is_never_written(self):
        self.write(self.open, ".gitattributes", "a.js binary\n")
        self.commit(self.open, "a.js merges as binary")
        ran = self._held("cherry-pick", "-n", "origin/evil~1")
        self._only_the_index_holds_the_payload(ran, "3")


class AFindingInAConflictThatStaysOutOfTheFolder(_BothWays):
    """An upstream branch whose first commit adds a.js holding the payload and whose second makes it
    clean, each pointing the link `link` somewhere else, and a folder with its own a.js and link."""

    def _link(self, repo: Path, target: str) -> None:
        link = self.owned(repo) / "link"
        if os.path.lexists(link):
            link.unlink()
        os.symlink(target, link)

    def arrange(self) -> None:
        self.git(self.upstream, "checkout", "-q", "-b", "evil")
        self.write(self.upstream, "a.js", _PAYLOAD)
        self._link(self.upstream, "first")
        self.commit(self.upstream, "a payload")
        self.write(self.upstream, "a.js", "theirs clean\n")
        self._link(self.upstream, "second one")
        self.commit(self.upstream, "theirs clean")
        self.git(self.upstream, "checkout", "-q", "main")
        self.write(self.open, "a.js", "mine\n")
        self._link(self.open, "the folder's own")
        self.commit(self.open, "mine")

    def test_a_payload_in_the_base_of_a_stop_left_out_of_the_folder_is_never_written(self):
        ran = self._held("cherry-pick", "origin/evil")
        self.assertFalse((ran.theirs / ".git" / "sequencer").exists())
        self.assertIn("120000", self.git(ran.theirs, "ls-files", "-u", "link"))
        self.assertIn(" 1\ta.js", self.git(ran.theirs, "ls-files", "-u", "a.js"))


class ATreeOfOneSideOfAConflict(_BothWays):

    def test_a_side_whose_entries_git_cannot_all_hold_in_one_tree_is_not_written(self):
        owned.own(self.open)
        self.addCleanup(owned.disown, self.open)
        self.write(self.open, "one.txt", "one\n")
        self.write(self.open, "two.txt", "two\n")
        one, two = (self.git(self.open, "hash-object", "-w", name).strip().encode() for name in ("one.txt", "two.txt"))
        self.assertTrue(in_progress._tree_of(self.open, [(b"d", b"100644", one)]))
        self.assertEqual(in_progress._tree_of(self.open, [(b"d", b"100644", one), (b"d/y", b"100644", two)]), "")


if __name__ == "__main__":
    import unittest
    unittest.main()
