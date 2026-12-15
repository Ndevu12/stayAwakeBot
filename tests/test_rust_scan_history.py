"""The engine reads what a repository still stores in its history as main's worker reads it: the same
note and stored payload for a clean history, a payload kept only on another branch, a path with more
stored versions than a read covers, a version git cannot read, Git LFS pointers, a stored symlink, an
oversized version, a repository with one commit, one with none, and one with no working tree."""
import hashlib
import os
import shutil
import unittest

from tests.support import samples
from tests.support.gitrepo import GitSandbox
from tests.support.local_scans import mains_scans, rusts_scans
from tests.support.rust_probe import built_example

LFS_SPEC = "https://git-lfs.github.com/spec/v1"


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class HistoryIsReadAsMainReadsIt(GitSandbox):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tool = built_example("saw-engine", "scan_local_probe")

    def setUp(self):
        super().setUp()
        self.home = self.owned(self.root / "home")
        self.home.mkdir()

    def both(self, path) -> dict:
        """Scan a repository's history with main's worker and with the engine, and require the same
        result. Takes the repository. Returns main's result."""
        main = mains_scans([str(path)], str(self.home), history=True)
        self.assertEqual(main, rusts_scans(self.tool, [str(path)], str(self.home), history=True))
        [result] = main
        return result

    def history_note(self, result: dict) -> str:
        """Find the note a history read leaves. Takes a result. Returns the note."""
        [note] = [note for note in result["notes"] if "stor" in note and ("History" in note or "history" in note)]
        return note

    def clean_repository(self, name: str = "work"):
        """Make a repository with two clean commits on main. Takes its name. Returns it."""
        repository = self.new_repo(name)
        self.write(repository, "index.js", "module.exports = 1;\n")
        self.commit(repository, "first")
        self.write(repository, "index.js", "module.exports = 2;\n")
        self.write(repository, "README.md", "clean\n")
        self.commit(repository, "second")
        return repository

    def test_a_clean_history(self):
        repository = self.clean_repository()
        self.git(repository, "switch", "-q", "-c", "other")
        self.write(repository, "lib/util.js", "export const ok = 1;\n")
        self.commit(repository, "other")
        self.git(repository, "switch", "-q", "main")
        result = self.both(repository)
        self.assertTrue(self.history_note(result).startswith("History was read: no confirmed payload"))
        self.assertNotIn("stored_payload", result)

    def payload_on_another_branch(self, name: str = "work"):
        """Make a repository whose checked-out files are clean and whose other branch holds the loader.
        Takes its name. Returns it."""
        repository = self.clean_repository(name)
        self.git(repository, "switch", "-q", "-c", "other")
        self.write(repository, "app/index.js", samples.loader_line() + "\n")
        self.commit(repository, "payload")
        self.git(repository, "switch", "-q", "main")
        return repository

    def test_a_payload_stored_only_on_another_branch(self):
        result = self.both(self.payload_on_another_branch())
        self.assertFalse(result["findings"])
        self.assertIn("app/index.js", result["stored_payload"])

    def test_a_path_with_more_stored_versions_than_a_read_covers(self):
        repository = self.new_repo("churn")
        for version in range(23):
            body = samples.loader_line() + "\n" if version == 20 else f"// version {version}\n"
            self.write(repository, "churn.js", body)
            self.commit(repository, f"v{version}")
        self.write(repository, "churn.js", "// clean tip\n")
        self.commit(repository, "clean tip")
        result = self.both(repository)
        self.assertIn("churn.js", result["stored_payload"])
        self.assertIn("past the 20 versions", self.history_note(result))

    def test_a_stored_version_git_cannot_read(self):
        repository = self.clean_repository()
        first = self.git(repository, "rev-parse", "HEAD~1:index.js").strip()
        (repository / ".git" / "objects" / first[:2] / first[2:]).unlink()
        result = self.both(repository)
        self.assertIn("could not be read at all", self.history_note(result))

    def lfs_pointer(self, body: bytes) -> str:
        """Write the Git LFS pointer naming some bytes. Takes the bytes. Returns the pointer."""
        return f"version {LFS_SPEC}\noid sha256:{hashlib.sha256(body).hexdigest()}\nsize {len(body)}\n"

    def test_a_git_lfs_pointer_whose_object_is_kept_elsewhere(self):
        repository = self.clean_repository()
        self.write(repository, "assets/blob.bin", self.lfs_pointer(b"kept on a server\n"))
        self.commit(repository, "pointer")
        result = self.both(repository)
        self.assertIn("in Git LFS and were not checked", self.history_note(result))

    def test_a_git_lfs_object_kept_here_is_read_in_place_of_its_pointer(self):
        repository = self.clean_repository()
        body = (samples.loader_line() + "\n").encode()
        digest = hashlib.sha256(body).hexdigest()
        store = repository / ".git" / "lfs" / "objects" / digest[:2] / digest[2:4]
        store.mkdir(parents=True)
        (store / digest).write_bytes(body)
        self.write(repository, "app/loader.js", self.lfs_pointer(body))
        self.commit(repository, "pointer")
        result = self.both(repository)
        self.assertIn("app/loader.js", result["stored_payload"])

    def test_a_pointer_holding_more_than_a_pointer_is_read_both_ways(self):
        repository = self.clean_repository()
        body = b"export const clean = 1;\n"
        digest = hashlib.sha256(body).hexdigest()
        store = repository / ".git" / "lfs" / "objects" / digest[:2] / digest[2:4]
        store.mkdir(parents=True)
        (store / digest).write_bytes(body)
        self.write(repository, "app/loader.js", self.lfs_pointer(body) + samples.loader_line() + "\n")
        self.commit(repository, "pointer")
        (repository / "app" / "loader.js").unlink()
        self.commit(repository, "pointer removed")
        result = self.both(repository)
        self.assertFalse(result["findings"])
        self.assertIn("app/loader.js", result["stored_payload"])

    def test_a_stored_symlink_that_redirects_a_write(self):
        repository = self.clean_repository()
        link = repository / "tools" / "postinstall"
        link.parent.mkdir()
        os.symlink(str(self.home / ".ssh" / "authorized_keys"), link)
        self.commit(repository, "link")
        link.unlink()
        self.commit(repository, "link removed")
        result = self.both(repository)
        self.assertIn("tools/postinstall", result["stored_payload"])

    def test_an_oversized_version_with_the_payload_at_its_end(self):
        repository = self.clean_repository()
        self.write(repository, "dist.js", "// filler\n" * 220_000 + samples.loader_line() + "\n")
        self.commit(repository, "bundle")
        self.write(repository, "dist.js", "// rebuilt\n")
        self.commit(repository, "rebuilt")
        result = self.both(repository)
        self.assertIn("dist.js", result["stored_payload"])

    def test_a_repository_with_one_commit(self):
        repository = self.new_repo("single")
        self.write(repository, "index.js", "module.exports = 1;\n")
        self.commit(repository, "only")
        result = self.both(repository)
        self.assertTrue(self.history_note(result).startswith("History was read: no confirmed payload"))

    def test_a_repository_with_no_commit(self):
        result = self.both(self.new_repo("empty"))
        self.assertEqual(self.history_note(result), "History was read: this repository stores no earlier version of any path.")

    def test_a_repository_with_no_working_tree(self):
        stored = self.owned(self.root / "stored.git")
        self.git(self.root, "clone", "-q", "--mirror", str(self.payload_on_another_branch()), str(stored))
        result = self.both(stored)
        self.assertIn("app/index.js", result["stored_payload"])


if __name__ == "__main__":
    unittest.main()
