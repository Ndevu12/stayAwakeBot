"""saw-platform hands a checked update's objects to the open folder as main does, and carries each
version the new index stages, the common version of a merge with two merge bases included."""
import io
import json
import os
import shutil
import stat
import subprocess
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from stayawake import cli
from stayawake.lib.git import owned
from stayawake.lib.git.write import transfer
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example

MAINS_REFUSAL = "the update could not be copied into the open folder"


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class ObjectTransferMatchesMain(GitSandbox):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tool = built_example("saw-platform", "transfer_probe")

    def _two_merge_bases(self, name: str) -> Path:
        """Build a repository on `ours`, where `ours` and `theirs` have two merge bases and both
        change the file the bases disagree on. Takes its name. Returns it."""
        repo = self.new_repo(name)
        self.write(repo, "f.txt", "start\n")
        self.commit(repo, "start")
        for branch, text in (("left", "left\n"), ("right", "right\n")):
            self.git(repo, "checkout", "-q", "-b", branch, "main")
            self.write(repo, "f.txt", text)
            self.commit(repo, branch)
        for branch, start, other in (("ours", "left", "right"), ("theirs", "right", "left")):
            self.git(repo, "checkout", "-q", "-b", branch, start)
            self.git_may_fail(repo, "merge", "-q", "--no-edit", other)
            self.write(repo, "f.txt", f"{branch} joined both\n")
            self.commit(repo, f"{branch} joins")
            self.write(repo, "f.txt", f"{branch} again\n")
            self.commit(repo, f"{branch} again")
        self.git(repo, "checkout", "-q", "ours")
        self.assertEqual(len(self.git(repo, "merge-base", "--all", "ours", "theirs").split()), 2)
        return repo

    def _holding(self, open_folder: Path) -> Path:
        """Make a saw-owned repository that borrows the open folder's objects, on `ours`. Takes the
        open folder. Returns the repository."""
        holding = self.owned(self.root / f"{open_folder.name}-holding")
        self.git(self.root, "clone", "-q", "--shared", "--no-checkout", str(open_folder), str(holding))
        for key, value in (("user.email", "t@t.test"), ("user.name", "T"), ("commit.gpgsign", "false")):
            self.git(holding, "config", key, value)
        self.git(holding, "checkout", "-q", "-B", "ours", "origin/ours")
        owned.own(holding)
        self.addCleanup(owned.disown, holding)
        return holding

    def _staged(self, holding: Path) -> list[str]:
        """List each version the index stages, at every stage. Takes the repository. Returns the ids."""
        listed = self.git(holding, "ls-files", "--stage")
        return sorted({line.split()[1] for line in listed.splitlines()})

    def _rusts(self, open_folder: Path, holding: Path, tips: list, staged: list, known: list) -> str:
        """Carry objects with saw-platform. Takes the open folder, the holding repository and the
        tips, staged versions and known objects. Returns why it did not carry them, empty when it did."""
        case = {"room": str(self.root / "room"), "into": str(open_folder), "from": str(holding),
                "tips": tips, "staged": staged, "known": known}
        done = subprocess.run([str(self.tool)], input=json.dumps(case), capture_output=True, text=True, check=True)
        return json.loads(done.stdout)["why"]

    def _held(self, repo: Path, ids: list[str]) -> list[str]:
        return [oid for oid in ids if oid not in (transfer.missing_objects(repo, ids) or [])]

    def test_main_refuses_a_conflicting_merge_with_two_merge_bases(self):
        open_folder = self._two_merge_bases("open")
        into = self.root / "govern-holding"
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(self.root / "state")}):
            prepared = self._govern("prepare", "--repo", str(open_folder), "--into", str(into),
                                    "--tool", "git", "--", "merge", "theirs")
            applied = self._govern("apply", "--repo", str(open_folder), "--into", str(into),
                                   "--expect", prepared["state_id"])
        self.assertEqual((applied["applied"], applied["reason"]), (False, MAINS_REFUSAL))

    def _govern(self, *args: str) -> dict:
        out = io.StringIO()
        with redirect_stdout(out):
            cli.main(["govern", args[0], "--json", *args[1:]])
        return json.loads(out.getvalue())

    def test_each_staged_version_is_carried_where_main_leaves_the_common_one_out(self):
        open_folder = self._two_merge_bases("open")
        holding = self._holding(open_folder)
        self.assertEqual(self.git_may_fail(holding, "merge", "-q", "--no-edit", "origin/theirs").returncode, 1)
        staged = self._staged(holding)
        common = [oid for oid in staged if oid not in self._held(open_folder, staged)]
        self.assertEqual(len(common), 1, "the merge stages one version no commit reaches")
        tips, known = [self.rev(holding, "origin/theirs")], [self.rev(holding, "ours")]

        self.assertEqual(transfer.adopt_objects(open_folder, holding, tips, known), "")
        self.assertEqual(transfer.missing_objects(open_folder, staged), common, "main's write refuses here")
        self.assertEqual(self._rusts(open_folder, holding, tips, [], known), "")
        self.assertEqual(transfer.missing_objects(open_folder, staged), common)

        self.assertEqual(self._rusts(open_folder, holding, tips, staged, known), "")
        self.assertEqual(transfer.missing_objects(open_folder, staged), [])

    def _arrival(self, side: str, name: str) -> tuple:
        """Carry one new commit holding one file into a fresh open folder. Takes the side that
        carries it and the file's name. Returns why it was not carried, the commit's objects the
        open folder lacks after, and the kind and mode of each file placed in its packs."""
        open_folder = self._two_merge_bases(f"open-{side}")
        holding = self._holding(open_folder)
        self.write(holding, name, "arrived\n")
        tips, known = [self.commit(holding, "arrived")], [self.rev(open_folder, "ours")]
        commit = self.git(holding, "rev-list", "--objects", "--no-object-names", tips[0], f"^{known[0]}").split()
        packs = open_folder / ".git" / "objects" / "pack"
        before = set(os.listdir(packs)) if packs.is_dir() else set()
        why = (transfer.adopt_objects(open_folder, holding, tips, known) if side == "main"
               else self._rusts(open_folder, holding, tips, [], known))
        placed = sorted((entry.rsplit(".", 1)[1], stat.S_IMODE(os.stat(packs / entry).st_mode))
                        for entry in set(os.listdir(packs)) - before)
        return why, transfer.missing_objects(open_folder, commit), placed

    def test_an_ordinary_update_lands_as_main_lands_it(self):
        mains, rusts = self._arrival("main", "new.txt"), self._arrival("rust", "new.txt")
        self.assertEqual(rusts, mains)
        self.assertEqual(mains, ("", [], [("idx", 0o444), ("pack", 0o444)]))

    def test_a_name_holding_a_carriage_return_lands_where_main_reports_an_object_missing(self):
        mains, rusts = self._arrival("main", "new\r.txt"), self._arrival("rust", "new\r.txt")
        self.assertEqual(mains[0], "1 new object(s) did not reach the operator repository")
        self.assertEqual(rusts, ("", [], [("idx", 0o444), ("pack", 0o444)]))


if __name__ == "__main__":
    unittest.main()
