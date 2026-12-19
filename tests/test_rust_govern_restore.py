"""`saw govern restore`'s git work puts the open folder back on a commit exactly as main's does, and
refuses wherever main refuses: the same reason and the same folder afterwards (files, modes, index,
refs, HEAD and state files)."""
import json
import os
import shutil
import subprocess
import unittest
from unittest import mock

from tests.support.govern_apply_twins import GovernApplyTwins
from tests.support.govern_prepare_twins import IDENTITY, LEFT_OUT
from tests.support.rust_probe import built_example


def outside_saw(twin, *args: str) -> None:
    """Run git in the open folder the way the operator does, letting it fail."""
    subprocess.run(["git", *args], cwd=twin.repo, capture_output=True,
                   env={**{k: v for k, v in os.environ.items() if not k.startswith(LEFT_OUT)}, **twin.env, **IDENTITY})


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class RestorePutsTheFolderBack(GovernApplyTwins):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-git", "restore_probe")

    def restored(self, twin, commit: str, main: bool) -> dict:
        env = {**{k: v for k, v in os.environ.items() if not k.startswith(LEFT_OUT)}, **twin.env}
        if main:
            from stayawake.lib.git import incoming
            with mock.patch.dict(os.environ, env, clear=True):
                reason = incoming.restore(twin.repo, commit)
        else:
            request = {"root": str(twin.repo), "commit": commit, "empty_hooks": str(twin.root / "hooks"),
                       "neutral": str(twin.root / "neutral" / "dir")}
            done = subprocess.run([str(self.probe)], input=json.dumps(request) + "\n", capture_output=True, text=True, env=env, check=True)
            reason = json.loads(done.stdout)["reason"]
        return {"reason": reason, "folder": twin.folder()}

    def same_restore(self, before, commit_of) -> dict:
        mains, rusts = self.apply_twins({"b.txt": "two\n", "a.txt": "changed\n"})
        found = []
        for twin, main in ((mains, True), (rusts, False)):
            commit = commit_of(twin)
            before(twin)
            found.append(self.restored(twin, commit, main))
        self.assertEqual(found[1], found[0])
        return found[0]

    def test_the_branch_goes_back_keeping_uncommitted_work(self):
        def moved(twin):
            twin.git(twin.repo, "merge", "-q", "--ff-only", "origin/main")
            twin.write(twin.repo, {"notes.txt": "mine\n", "a.txt": "edited\n"})
        answer = self.same_restore(moved, lambda twin: twin.git(twin.repo, "rev-parse", "HEAD").strip())
        self.assertEqual(answer["reason"], "", answer)

    def test_a_commit_the_folder_does_not_hold_and_a_merge_in_progress_are_refused(self):
        refused = self.same_restore(lambda twin: None, lambda twin: "0" * 40)
        self.assertEqual(refused["reason"], "saw does not have the tree to put back")

        def merging(twin):
            twin.write(twin.repo, {"a.txt": "mine\n"})
            twin.git(twin.repo, "commit", "-qam", "mine")
            outside_saw(twin, "merge", "origin/main")
        refused = self.same_restore(merging, lambda twin: twin.git(twin.repo, "rev-parse", "HEAD").strip())
        self.assertEqual(refused["reason"], "uncommitted work would be overwritten, so the folder was not changed")


if __name__ == "__main__":
    unittest.main()
