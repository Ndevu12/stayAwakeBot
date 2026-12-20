"""The Rust `saw govern prepare` answers an incoming update exactly as main's does: the same document,
the same exit, the same state file in the holding folder, and the same status and held-command records,
for twin folders built the same way."""
import fcntl
import os
import shutil
import sys
import unittest

from tests.support.govern_prepare_twins import GovernPrepareTwins, LOADER, PACKED


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class GovernPrepareAnswersAsMainDoes(GovernPrepareTwins):
    def test_a_clean_update_is_ready_to_apply(self):
        answer = self.same({"b.txt": "two\n"}, ["merge", "--ff-only", "origin/main"])
        self.assertEqual((answer["exit"], answer["state"]["releasable"]), (0, True))

    def test_an_infected_update_is_held(self):
        answer = self.same({"loader.js": LOADER}, ["merge", "--ff-only", "origin/main"], extra=["--no-one-to-ask"])
        self.assertEqual(answer["document"]["scan"]["results"][0]["verdict"], "infected", answer)

    def test_a_file_that_runs_on_arrival_is_asked_about(self):
        answer = self.same({".husky/pre-commit": "npm test\n"}, ["merge", "--ff-only", "origin/main"])
        self.assertTrue(answer["state"]["asks"], answer)

    def test_a_checkout_and_a_reset_are_judged(self):
        self.same({"b.txt": "two\n"}, ["checkout", "-q", "-b", "topic", "origin/main"])
        self.same({"b.txt": "two\n"}, ["reset", "--hard", "origin/main"])

    def test_findings_the_folder_already_had_are_set_aside(self):
        self.same({"packed.js": PACKED + "// changed\n"}, ["merge", "--ff-only", "origin/main"],
                  folder={"packed.js": PACKED})

    def test_a_folder_saw_cannot_write_into_is_checked_and_left_to_the_user(self):
        self.same({"b.txt": "two\n"}, ["--work-tree=.", "merge", "--ff-only", "origin/main"])
        self.same({"loader.js": LOADER}, ["--work-tree=.", "merge", "--ff-only", "origin/main"])

    def test_a_command_git_refuses_is_left_to_the_user(self):
        answer = self.same({"b.txt": "two\n"}, ["checkout", "no-such-branch"])
        self.assertEqual(answer["exit"], 2)

    def test_main_s_general_refusal_holds(self):
        self.same({"b.txt": "two\n"}, ["fetch", "--upload-pack=/bin/true"])
        self.same({"b.txt": "two\n"}, ["-c", "core.sshCommand=/usr/bin/ssh", "merge", "origin/main"])
        self.same({"b.txt": "two\n"}, ["rebase", "--exec", "true", "origin/main"])
        self.same({"b.txt": "two\n"}, ["pull"])

    def test_a_setting_running_a_folder_file_is_asked_about(self):
        self.same({"b.txt": "two\n"}, ["-c", "core.hooksPath=hooks", "merge", "origin/main"],
                  folder={"hooks/pre-commit": "true\n"})

    def test_every_holding_folder_refusal(self):
        def inside(twin):
            twin.into = twin.repo / "hold"
        self.same({"b.txt": "two\n"}, ["merge", "origin/main"], before=inside)

        def foreign(twin):
            twin.into.mkdir()
            (twin.into / "mine.txt").write_text("x")
        self.same({"b.txt": "two\n"}, ["merge", "origin/main"], before=foreign)

        def not_writable(twin):
            (twin.root / "locked").mkdir()
            (twin.root / "locked").chmod(0o500)
            self.addCleanup((twin.root / "locked").chmod, 0o700)
            twin.into = twin.root / "locked" / "hold"
        if os.geteuid() != 0:
            self.same({"b.txt": "two\n"}, ["merge", "origin/main"], before=not_writable)

    def test_a_busy_holding_folder(self):
        holds = []

        def busy(twin):
            twin.into.mkdir()
            lock = os.open(twin.into / ".saw-lock", os.O_RDWR | os.O_CREAT, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            holds.append(lock)
        try:
            answer = self.same({"b.txt": "two\n"}, ["merge", "origin/main"], before=busy)
        finally:
            for lock in holds:
                os.close(lock)
        self.assertEqual(answer["document"]["outcome"], "busy")

    def test_a_command_that_brings_nothing(self):
        self.same({"b.txt": "two\n"}, ["worktree", "list"])
        self.same({"b.txt": "two\n"}, ["reset", "--hard", "HEAD"])
        self.same({"b.txt": "two\n"}, ["clone", "https://example.invalid/your-org/your-repo.git"])

    def test_names_the_platform_allows(self):
        self.same({"aux.txt": "two\n", "con/x.txt": "three\n"}, ["merge", "--ff-only", "origin/main"])
        if sys.platform.startswith("linux"):
            self.same({b"caf\xe9.txt": "two\n"}, ["merge", "--ff-only", "origin/main"])

if __name__ == "__main__":
    unittest.main()


if __name__ == "__main__":
    unittest.main()
