"""The Rust `saw guard setup` writes the files main writes and answers as main does on the same repositories."""
import json
import unittest

from tests.support.guard_setup_sides import LATEST_SHA, OPEN_GATES, RELEASE, RELEASES, GuardSetupSides
from tests.test_rust_guard_check_drift import LOCAL_ACTION, OLD_SHA, TOKEN

GATE = ".github/workflows/saw-guard.yml"


class GuardSetupWritesWhatMainWrites(GuardSetupSides):
    """Compares runs that change the working tree or nothing at all."""

    def test_a_repository_with_no_gate(self):
        repo = self.repository("app", {})
        self.assertIn("dry run: would install", self.same(str(repo), "--dry-run")["stdout"])
        wrote = self.same(str(repo))
        self.assertIn(f"wrote {GATE}", wrote["stdout"])
        self.assertIn(f"{RELEASE}/commits/refs/tags/v1.4.0", self.sent_by_rust)
        self.assertIn(LATEST_SHA, wrote["files"][f"work/app/{GATE}"])
        self.same(folder=repo)
        self.same(str(repo), "--ref", OLD_SHA)
        self.same(str(repo), "--ref", "v1.4.0", "--dry-run")

    def test_each_kind_of_gate_already_there(self):
        for name, text in OPEN_GATES.items():
            files = {".github/actions/scan/action.yml": LOCAL_ACTION} if name == "local-action" else {}
            for place in ("guard.yml", "saw-guard.yml"):
                repo = self.repository(f"{name}-{place[:-4]}", {f".github/workflows/{place}": text, **files})
                with self.subTest(gate=name, place=place):
                    self.same(str(repo), "--dry-run")
                    self.same(str(repo))

    def test_the_gate_setup_wrote_is_up_to_date_and_moves_to_a_named_commit(self):
        repo = self.repository("app", {})
        self.mains([str(repo), "-b", "main", "-b", "develop"], self.work, self.variables, RELEASES, None, None, {})
        self.assertIn("already up to date", self.same(str(repo), "-b", "main", "-b", "develop")["stdout"])
        self.assertIn("already up to date", self.same(str(repo))["stdout"])
        self.assertIn("wrote", self.same(str(repo), "--ref", OLD_SHA)["stdout"])

    def test_every_named_branch_is_scanned_on_push(self):
        repo = self.repository("app", {}, branches=("develop",))
        both = self.same(str(repo), "-b", "main", "-b", "develop")["files"][f"work/app/{GATE}"]
        self.assertEqual(self.same(str(repo), "-b", "develop", "--branch", "main")["files"][f"work/app/{GATE}"], both)
        for named in (["main", "main"], ["develop"], ["release/1.x", "it's", "main"]):
            self.same(str(repo), *[word for branch in named for word in ("-b", branch)])

    def test_a_file_setup_must_not_write_through(self):
        inside = self.repository("linked-file", {"elsewhere.yml": "kept\n"})
        (inside / ".github/workflows").mkdir(parents=True)
        (inside / GATE).symlink_to("../../elsewhere.yml")
        outside = self.repository("linked-folder", {})
        (self.work / "outside").mkdir()
        (outside / ".github").symlink_to(self.work / "outside")
        blocked = self.repository("blocked", {".github": "a file\n"})
        for repo in (inside, outside, blocked):
            with self.subTest(repo=repo.name):
                self.same(str(repo))

    def test_a_gate_with_windows_line_ends_beside_a_workflow_that_is_not_text(self):
        repo = self.repository("app", {})
        (repo / ".github/workflows").mkdir(parents=True)
        (repo / ".github/workflows/gate.yml").write_bytes(OPEN_GATES["behind"].replace("\n", "\r\n").encode())
        (repo / ".github/workflows/odd.yml").write_bytes(b"# caf\xe9\non: push\njobs: {}\n")
        self.same(str(repo), "--dry-run")
        self.same(str(repo))

    def test_releases_that_cannot_be_read(self):
        repo = self.repository("app", {})
        self.assertIn("couldn't resolve the latest SAW Guard release", self.same(str(repo), releases={})["stdout"])
        self.same(str(repo), "--ref", "v9.9.9")
        self.same(str(repo), "--ref", "main", releases={**RELEASES, f"GET {RELEASE}/commits/tags/main": {"status": 422, "body": "{}"}})
        for path in (f"GET {RELEASE}/releases/latest", f"GET {RELEASE}/commits/tags/v1.4.0"):
            broken = {name: answer for name, answer in RELEASES.items() if name.replace("refs/", "") != path}
            self.same(str(repo), token=TOKEN, source="gh", releases=broken)
            self.same(str(repo), releases=broken)

    def test_several_repositories(self):
        for name in ("one", "two", "three"):
            self.repository(name, {} if name == "one" else {".github/workflows/guard.yml": OPEN_GATES["healthy" if name == "two" else "behind"]})
        self.same(".", "--dry-run", "-j", "1")
        self.same(".", "-j", "1")
        self.same(".", "-j", "3", concurrent=True)
        self.same("one", "three", "missing", "-j", "1")


del GuardSetupSides

if __name__ == "__main__":
    unittest.main()
