"""The engine reads a repository with no working tree from the files its HEAD holds, and finds and
records there what main's scan of the same repository finds and records."""
import shutil
import unittest
from pathlib import Path

from tests.support import samples
from tests.support.examination import mains_result, rusts_result
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example

SIZE_LIMIT = 100_000
PADDING = "let quiet = 1;\n" * 20_000


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class StoredTreeIsReadAsMainReadsIt(GitSandbox):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tool = built_example("saw-engine", "examine_probe")

    def setUp(self):
        super().setUp()
        self.work = self.new_repo("work")

    def bare_copy(self) -> Path:
        """Commit the work repository and clone it with no working tree. Returns the clone."""
        self.commit(self.work, "files")
        bare = self.root / "stored.git"
        self.git(self.root, "clone", "-q", "--bare", str(self.work), str(bare))
        return self.owned(bare)

    def both(self, root: Path, include_only=None, max_file_bytes=None) -> dict:
        """Examine the files HEAD holds with main and with the engine, and require the same result.
        Takes the repository, the files the examination is narrowed to and the size limit. Returns
        main's result."""
        main = mains_result(root, include_only, stored_tree=True, max_file_bytes=max_file_bytes)
        rust = rusts_result(self.tool, root, include_only, stored_tree=True, max_file_bytes=max_file_bytes)
        self.assertEqual(main, rust)
        return main

    def test_findings_in_the_files_head_holds_match_main(self):
        samples.write_infected_project(self.work / "app")
        self.write(self.work, "node_modules/kit/index.js", samples.loader_line() + "\n")
        self.write(self.work, "docs/notes.md", "plain notes\n")
        (self.work / "linked.js").symlink_to("app")
        main = self.both(self.bare_copy())
        self.assertTrue(main["findings"])

    def test_files_over_the_size_limit_are_read_as_main_reads_them(self):
        loader = samples.loader_line()
        self.write(self.work, "big/tail.js", PADDING + loader + "\n")
        self.write(self.work, "big/middle.txt", PADDING + loader + "\n" + PADDING)
        (self.work / "big" / "blob.bin").write_bytes(b"\0\1" * 100_000 + loader.encode() + b"\0" * 1_000)
        self.write(self.work, "small.js", loader + "\n")
        main = self.both(self.bare_copy(), max_file_bytes=SIZE_LIMIT)
        self.assertTrue(main["findings"])

    def test_a_narrowed_reading_reads_only_the_names_given(self):
        samples.write_infected_project(self.work / "app")
        self.write(self.work, "other.js", samples.loader_line() + "\n")
        bare = self.bare_copy()
        self.both(bare, include_only=["other.js", "not-held.js"])

    def test_a_repository_without_a_commit_holds_nothing_to_read(self):
        bare = self.owned(self.root / "empty.git")
        self.git(self.root, "init", "-q", "--bare", str(bare))
        main = self.both(bare)
        self.assertEqual((main["findings"], main.get("error")), ([], None))

    def test_a_head_git_cannot_list_is_recorded_as_main_records_it(self):
        self.write(self.work, "app.js", samples.loader_line() + "\n")
        bare = self.bare_copy()
        commit = self.git(bare, "rev-parse", "HEAD").strip()
        (bare / "objects" / commit[:2] / commit[2:]).unlink()
        main = self.both(bare)
        self.assertIn("the files of HEAD", main.get("error") or "")


if __name__ == "__main__":
    unittest.main()
