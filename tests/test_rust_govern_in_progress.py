"""The Rust `saw govern prepare` and `saw govern apply` carry an update that stops in the middle of a
merge, rebase, cherry-pick or revert into the open folder exactly as main's do, and refuse wherever
main refuses: the same documents and exits, the same folder afterwards (files, modes, index entries
with their conflict stages, refs, HEAD and every operation state file) and the same status, held and
carried records. Continuing a rebase saw carried in is answered as main answers it, and `saw govern
restore` after each answers as main's does."""
import hashlib
import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

from tests.support.govern_apply_twins import GovernApplyTwins
from tests.support.govern_prepare_twins import FAKE_SSH, IDENTITY, LEFT_OUT, LOADER

CONFLICTING = {"a.txt": "changed\n"}
STATE_FILES = ("MERGE_HEAD", "MERGE_MSG", "MERGE_MODE", "SQUASH_MSG", "CHERRY_PICK_HEAD", "REVERT_HEAD", "REBASE_HEAD",
               "AUTO_MERGE", "ORIG_HEAD", "FETCH_HEAD", "HEAD")


def prepare(*args):
    """Prepare, each recorded file digest checked against the holding copy's file, then compared by
    that file with the twin's own folders set aside."""
    def run(twin, program):
        answer = twin.prepare(program, list(args), [])
        for entry in ((answer["state"] or {}).get("stopped") or {}).get("file_digests", []):
            data = (twin.into / "repo.git" / entry[0]).read_bytes()
            assert hashlib.sha256(data).hexdigest() == entry[1], entry
            entry[1] = twin.normalised(data.decode(errors="replace"))
        return answer
    return run


def applied(twin, program, extra: list) -> dict:
    """Apply, with the carried record left to `left`, which reads it without the folder's key."""
    answer = twin.apply(program, extra)
    answer["ledger"] = {name: body for name, body in answer["ledger"].items() if "/govern/carried/" not in name}
    return answer


def apply(*extra):
    return lambda twin, program: applied(twin, program, list(extra))


def accepting(*more):
    return lambda twin, program: applied(twin, program, ["--accept", twin.recorded("commit"), *more])


def restore(twin, program):
    answer = twin.run(program, "restore", [])
    answer.update(status=twin.records("status"))
    return answer


def left(twin, program):
    """Read every operation state file the folder holds, its index and the held and carried records."""
    git_dir = twin.repo / ".git"
    found = {name: (git_dir / name).read_bytes().decode(errors="replace") for name in STATE_FILES if (git_dir / name).is_file()}
    for folder in ("rebase-merge", "sequencer"):
        for path in sorted((git_dir / folder).rglob("*")) if (git_dir / folder).is_dir() else []:
            found[path.relative_to(git_dir).as_posix()] = path.read_bytes().decode(errors="replace") if path.is_file() else "folder"
    records = twin.root / "state" / "saw" / "govern"
    beside = {path.name for path in (records / "carried").glob("*.json")} <= {path.name for path in (records / "status").glob("*.json")}
    return twin.normalised({"state": found, "index": twin.git(twin.repo, "ls-files", "-s"), "held": twin.records("held"),
                            "carried": twin.records("carried"), "carried_beside_status": beside})


def committed(files: dict, message: str = "mine"):
    def commit(twin):
        twin.write(twin.repo, files)
        twin.git(twin.repo, "add", "-A")
        twin.git(twin.repo, "commit", "-qm", message)
    return commit


def resolved(twin, program):
    twin.write(twin.repo, {"a.txt": "resolved\n"})
    twin.git(twin.repo, "add", "a.txt")
    return {}


def configured(*settings, first=None):
    def configure(twin):
        if first:
            first(twin)
        for key, value in settings:
            twin.git(twin.repo, "config", key, value)
    return configure


def over_ssh(then):
    """Reach the origin over a stand-in ssh, the way a pull reaches a remote saw replays."""
    def reach(twin):
        twin.write(twin.root, {"bin/fake-ssh": FAKE_SSH})
        (twin.root / "bin" / "fake-ssh").chmod(0o755)
        twin.env["GIT_SSH_COMMAND"] = str(twin.root / "bin" / "fake-ssh")
        twin.git(twin.repo, "remote", "set-url", "origin", f"ssh://localhost{twin.root / 'origin.git'}")
        then(twin)
    return reach


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class AMergeThatStops(GovernApplyTwins):
    def test_a_merge_stopped_for_conflicts_is_carried_in(self):
        answers = self.same_steps(CONFLICTING, None, [prepare("merge", "origin/main"), apply(), left, restore],
                                  before=committed({"a.txt": "mine\n"}))
        self.assertEqual(answers[0]["document"]["conflicts"], ["a.txt"], answers[0])
        self.assertEqual((answers[1]["exit"], answers[1]["document"]["outcome"]), (2, "brought_in"), answers[1])
        self.assertIn("MERGE_HEAD", answers[2]["state"], answers[2])

    def test_uncommitted_work_on_a_conflicted_file_is_refused(self):
        def edited(twin):
            twin.write(twin.repo, {"a.txt": "unsaved\n"})
        answers = self.same_steps(CONFLICTING, None, [prepare("merge", "origin/main"), lambda twin, _: edited(twin) or {}, apply(), left],
                                  before=committed({"a.txt": "mine\n"}))
        self.assertEqual(answers[2]["document"]["reason"], "uncommitted work would be overwritten, so the folder was not changed")

    def test_an_infected_side_is_held_until_let_in(self):
        answers = self.same_steps({**CONFLICTING, "loader.js": LOADER}, None,
                                  [prepare("merge", "origin/main"), apply(), accepting(), accepting("--confirm", "repo"), left],
                                  before=committed({"a.txt": "mine\n"}))
        self.assertEqual([answer["document"].get("outcome") for answer in answers[1:4]], ["held", "held", "brought_in"], answers)

    def test_a_pull_that_stops_is_carried_in(self):
        answers = self.same_steps(CONFLICTING, None, [prepare("pull", "--no-rebase"), apply(), left, restore],
                                  before=over_ssh(committed({"a.txt": "mine\n"})))
        self.assertEqual(answers[1]["document"]["outcome"], "brought_in", answers[1])

    def test_a_state_file_changed_after_the_check_is_not_carried(self):
        def changed(twin, program):
            message = twin.into / "repo.git" / "MERGE_MSG"
            message.write_bytes(message.read_bytes() + b"added after the check\n")
            return {}
        answers = self.same_steps(CONFLICTING, None, [prepare("merge", "origin/main"), changed, apply(), left],
                                  before=committed({"a.txt": "mine\n"}))
        self.assertEqual(answers[2]["document"]["reason"],
                         "the holding directory no longer holds the checked update. Run the command again")

    def test_a_merge_whose_signer_fails_is_carried_in(self):
        before = configured(("commit.gpgsign", "true"), ("gpg.format", "ssh"), ("user.signingkey", "/nonexistent/saw-key"),
                            first=committed({"mine.txt": "mine\n"}))
        answers = self.same_steps({"b.txt": "two\n"}, None, [prepare("pull", "--no-rebase"), apply(), left, restore],
                                  before=over_ssh(before))
        self.assertIn("MERGE_HEAD", answers[2]["state"], answers)


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class ARebaseThatStops(GovernApplyTwins):
    def test_a_rebase_is_carried_in_then_continued(self):
        answers = self.same_steps(CONFLICTING, None,
                                  [prepare("rebase", "origin/main"), apply(), left, resolved, prepare("rebase", "--continue"), restore],
                                  before=committed({"a.txt": "mine\n"}))
        self.assertEqual(answers[4]["document"]["reason"], "the rest of the rebase is what saw checked", answers[4])

    def test_a_rebase_with_commits_left_is_continued(self):
        def two(twin):
            committed({"a.txt": "mine\n"}, "first")(twin)
            committed({"later.txt": "later\n"}, "second")(twin)
        answers = self.same_steps(CONFLICTING, None,
                                  [prepare("rebase", "origin/main"), apply(), left, resolved, prepare("rebase", "--continue")], before=two)
        self.assertEqual(len(answers[2]["carried"][0]["picks"]), 1, answers[2])

    def test_continuing_a_rebase_saw_did_not_carry(self):
        def started(twin):
            committed({"a.txt": "mine\n"})(twin)
            subprocess.run(["git", "rebase", "origin/main"], cwd=twin.repo, capture_output=True,
                           env={**{k: v for k, v in os.environ.items() if not k.startswith(LEFT_OUT)}, **twin.env, **IDENTITY})
            resolved(twin, None)
        answers = self.same_steps(CONFLICTING, None, [prepare("rebase", "--continue"), left], before=started)
        self.assertEqual(answers[0]["exit"], 0, answers[0])


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class APickOrRevertThatStops(GovernApplyTwins):
    def test_a_cherry_pick_is_carried_in(self):
        answers = self.same_steps(CONFLICTING, None, [prepare("cherry-pick", "origin/main"), apply(), left, restore],
                                  before=committed({"a.txt": "mine\n"}))
        self.assertIn("CHERRY_PICK_HEAD", answers[2]["state"], answers[2])

    def test_a_revert_is_carried_in(self):
        def two(twin):
            committed({"a.txt": "mine\n"}, "first")(twin)
            committed({"a.txt": "mine again\n"}, "second")(twin)
        answers = self.same_steps({"b.txt": "two\n"}, None, [prepare("revert", "--no-edit", "HEAD~1"), apply(), left, restore], before=two)
        self.assertIn("REVERT_HEAD", answers[2]["state"], answers[2])


if __name__ == "__main__":
    unittest.main()
