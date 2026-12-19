"""The Rust `saw govern apply` writes a checked update into the open folder exactly as main's does, and
refuses wherever main refuses: the same document, the same exit, the same folder afterwards (files,
modes, index, refs, HEAD and state files) and the same status and ledger records. `saw govern
verdict` answers each state the same way."""
import fcntl
import json
import os
import shutil
import sys
import time
import unittest

from tests.support.govern_apply_twins import GovernApplyTwins
from tests.support.govern_prepare_twins import LOADER, Twin

MERGE = ["merge", "--ff-only", "origin/main"]


def apply(*extra):
    return lambda twin, program: twin.apply(program, list(extra))


def verdict(twin, program):
    return twin.verdict(program)


def accepting(*more):
    return lambda twin, program: twin.apply(program, ["--accept", twin.recorded("commit"), *more])


def applying_status(base_of, commit_of, paths=()):
    def write(twin):
        folder = twin.root / "state" / "saw" / "govern" / "status"
        folder.mkdir(parents=True, exist_ok=True)
        repo = str(twin.repo)
        applying = {"base": base_of(twin), "commit": commit_of(twin), "paths": list(paths)}
        body = {"repo": repo, "phase": "checking", "at": int(time.time() * 1000), "reasons": [],
                "step": "applying the checked update", "applying": applying}
        from stayawake.bots.security.govern_status import folder_key
        (folder / f"{folder_key(repo)}.json").write_text(json.dumps(body))
    return write


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class GovernApplyWritesAsMainDoes(GovernApplyTwins):
    def test_a_clean_fast_forward_is_applied(self):
        answers = self.same_steps({"b.txt": "two\n", "a.txt": "changed\n"}, MERGE, [apply()])
        self.assertEqual((answers[0]["exit"], answers[0]["document"]["outcome"]), (0, "brought_in"), answers[0])

    def test_names_not_utf8_are_applied_where_the_platform_allows_them(self):
        if sys.platform.startswith("linux"):
            answers = self.same_steps({b"caf\xe9.txt": "two\n", b"caf\xe8.txt": "three\n"}, MERGE, [apply()])
            self.assertEqual(answers[0]["document"]["outcome"], "brought_in", answers[0])

    def test_a_checkout_is_applied(self):
        answers = self.same_steps({"b.txt": "two\n", "tool.sh": "echo hi\n"}, ["checkout", "-q", "-b", "topic", "origin/main"],
                                  [apply()])
        self.assertEqual(answers[0]["document"]["outcome"], "brought_in", answers[0])

    def test_an_infected_update_is_held_then_let_in_with_the_folder_named(self):
        answers = self.same_steps({"loader.js": LOADER}, MERGE,
                                  [apply(), verdict, accepting(), apply("--accept", "0" * 40), accepting("--confirm", "repo"), verdict])
        self.assertEqual([answer["document"].get("outcome") for answer in answers[:5]],
                         ["held", None, "held", "held", "brought_in"], answers)
        self.assertEqual(answers[5]["document"]["code"], "let-in-by-you", answers[5])

    def test_expect_matching_and_not_matching(self):
        def expected(twin, program):
            return twin.apply(program, ["--expect", twin.recorded("state_id")])
        answers = self.same_steps({"b.txt": "two\n"}, MERGE, [apply("--expect", "not-this-check"), expected])
        self.assertEqual([answer["document"]["outcome"] for answer in answers], ["state_changed", "brought_in"])

    def test_a_folder_changed_after_the_check_is_refused(self):
        def edited(twin):
            (twin.repo / "a.txt").write_text("mine\n")

        def head_moved(twin):
            twin.git(twin.repo, "checkout", "-q", "-b", "elsewhere")

        def index_changed(twin):
            twin.git(twin.repo, "update-index", "--chmod=+x", "a.txt")

        def committed(twin):
            (twin.repo / "c.txt").write_text("c\n")
            twin.git(twin.repo, "add", "c.txt")
            twin.git(twin.repo, "commit", "-qm", "mine")
        for change in (edited, head_moved, index_changed, committed):
            answers = self.same_steps({"a.txt": "changed\n"}, MERGE, [apply()], after_prepare=change)
            self.assertEqual(answers[0]["document"]["applied"], False, (change.__name__, answers[0]))

    def test_an_interrupted_apply_names_where_the_folder_is(self):
        head = lambda twin: twin.git(twin.repo, "rev-parse", "HEAD").strip()  # noqa: E731
        upstream = lambda twin: twin.git(twin.repo, "rev-parse", "origin/main").strip()  # noqa: E731

        def dirty(twin):
            applying_status(head, upstream)(twin)
            (twin.repo / "b.txt").write_text("half\n")
        for after_prepare in (applying_status(head, upstream), applying_status(upstream, head), dirty):
            answers = self.same_steps({"b.txt": "two\n"}, MERGE, [verdict, apply()], after_prepare=after_prepare)
            self.assertEqual(answers[1]["document"]["outcome"], "folder_may_have_changed", answers[1])
        self.assertEqual(answers[0]["document"]["interrupted"], {"matches": "neither"})

    def test_a_busy_holding_folder(self):
        holds = []

        def busy(twin):
            lock = os.open(twin.into / ".saw-lock", os.O_RDWR | os.O_CREAT, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            holds.append(lock)
        try:
            answers = self.same_steps({"b.txt": "two\n"}, MERGE, [apply()], after_prepare=busy)
        finally:
            for lock in holds:
                os.close(lock)
        self.assertEqual(answers[0]["document"]["outcome"], "busy")

    def test_nothing_to_apply_and_an_unusable_holding_folder(self):
        def inside(twin):
            twin.into = twin.repo / "hold"
        answers = self.same_steps({"b.txt": "two\n"}, None, [apply(), verdict])
        self.assertEqual(answers[0]["document"]["outcome"], "nothing_to_apply")
        self.assertEqual(answers[1]["document"]["code"], "unknown-commit")
        answers = self.same_steps({"b.txt": "two\n"}, None, [apply()], before=inside)
        self.assertEqual(answers[0]["document"]["outcome"], "holding_unusable")

    def test_a_write_that_fails_partway_puts_the_folder_back(self):
        def blocked(twin):
            (twin.repo / "sub").mkdir()
            (twin.repo / "sub").chmod(0o555)
            self.addCleanup((twin.repo / "sub").chmod, 0o755)
        answers = self.same_steps({"a.txt": "changed\n", "sub/b.txt": "two\n"}, MERGE, [apply()], after_prepare=blocked)
        self.assertEqual(answers[0]["document"]["outcome"], "not_brought_in", answers[0])
        self.assertEqual(answers[0]["folder"]["files"]["a.txt"][1], "one\n")

    def test_a_write_left_part_way_says_where_the_folder_is(self):
        def blocked(twin):
            (twin.repo / ".git" / "ORIG_HEAD").unlink(missing_ok=True)
            (twin.repo / ".git" / "ORIG_HEAD").mkdir()
        answers = self.same_steps({"b.txt": "two\n"}, MERGE, [apply()], after_prepare=blocked)
        self.assertEqual((answers[0]["document"]["outcome"], answers[0]["document"]["matches"]),
                         ("folder_may_have_changed", "update"), answers[0])
        self.assertEqual(answers[0]["folder"]["left"], ["ORIG_HEAD.saw"])

    def test_verdict_on_a_folder_with_no_commit(self):
        def unborn(twin):
            shutil.rmtree(twin.repo)
            twin.git(twin.root, "init", "-q", str(twin.repo))
        answers = self.same_steps({"b.txt": "two\n"}, None, [verdict], before=unborn)
        self.assertEqual(answers[0]["document"]["code"], "could-not-answer")


def divergent(twin):
    """A folder that committed local.txt, with a topic branch two commits ahead of where it began."""
    twin.git(twin.repo, "checkout", "-q", "-b", "topic")
    for name in ("topic.txt", "more.txt"):
        Twin.write(twin.repo, {name: f"{name}\n"})
        twin.git(twin.repo, "add", name)
        twin.git(twin.repo, "commit", "-qm", name)
    twin.git(twin.repo, "checkout", "-q", "main")
    Twin.write(twin.repo, {"local.txt": "local\n", "tool.sh": "#!/bin/sh\n"})
    os.chmod(twin.repo / "tool.sh", 0o755)
    os.symlink("local.txt", twin.repo / "link")
    twin.git(twin.repo, "add", "-A")
    twin.git(twin.repo, "commit", "-qm", "local work")


def with_uncommitted_work(stashed):
    def arrange(twin):
        divergent(twin)
        Twin.write(twin.repo, {"local.txt": "not committed\n"})
        if stashed:
            twin.git(twin.repo, "stash", "-q")
    return arrange


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class EverydayCommandsLandAsMainLandsThem(GovernApplyTwins):
    def test_each_lands_as_main_lands_it(self):
        making_commits = (["merge", "--no-edit", "origin/main"], ["rebase", "origin/main"], ["cherry-pick", "topic"],
                          ["revert", "--no-edit", "HEAD"])
        moving = (["checkout", "topic"], ["switch", "-c", "fresh", "origin/main"], ["reset", "--hard", "origin/main"],
                  ["reset", "--soft", "HEAD~1"], ["reset", "HEAD~1"], ["checkout", "origin/main", "--", "b.txt"])
        for args in (*making_commits, *moving):
            with self.subTest(args=args):
                answers = self.same_steps({"b.txt": "two\n"}, args, [apply()], before=divergent, dated=args in making_commits)
                self.assertEqual(answers[0]["document"]["outcome"], "brought_in", answers[0])

    def test_stashing_and_popping_land_as_main_lands_them(self):
        for args, stashed in ((["stash"], False), (["merge", "--no-edit", "origin/main"], False),
                              (["stash", "pop"], True), (["stash", "apply"], True)):
            with self.subTest(args=args):
                answers = self.same_steps({"b.txt": "two\n"}, args, [apply()], before=with_uncommitted_work(stashed),
                                          dated=args[0] != "stash" or not stashed)
                self.assertEqual(answers[0]["document"]["outcome"], "brought_in", answers[0])


if __name__ == "__main__":
    unittest.main()
