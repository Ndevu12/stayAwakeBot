"""The engine reads what a repository's checkout holds beside its files, as main's scan of the
repository does: backups a cleanup left unchanged, the copies an older fix kept, and what history
stores beyond the files checked out."""
import shutil
import unittest

from tests.support import samples
from tests.support.examination import mains_result, rusts_result
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example

ROLLBACK = ".saw/rollback"
INFECTED_CONFIG = "postcss.config.mjs"


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class CheckoutIsReadAsMainReadsIt(GitSandbox):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tool = built_example("saw-engine", "examine_probe")

    def setUp(self):
        super().setUp()
        self.home = str(self.owned(self.root / "home"))
        self.repo = self.new_repo("project")
        self.write(self.repo, "README.md", "readme\n")
        self.commit(self.repo, "init")

    def both(self) -> dict:
        """Examine the repository with main and with the engine, and require the same result.
        Returns main's result."""
        main = mains_result(self.repo, None, self.home)
        self.assertEqual(main, rusts_result(self.tool, self.repo, None, self.home))
        return main

    def keep_a_copy(self, relative: str, text: str) -> None:
        self.write(self.repo, f"{ROLLBACK}/{relative}", text)

    def test_backups_a_cleanup_left_unchanged_are_residue(self):
        for index in range(7):
            self.write(self.repo, f"src/same{index}.js", f"same {index}\n")
            self.keep_a_copy(f"src/same{index}.js", f"same {index}\n")
        self.write(self.repo, "src/changed.js", "now\n")
        self.keep_a_copy("src/changed.js", "before\n")
        self.keep_a_copy("src/gone.js", "gone\n")
        (self.repo / ROLLBACK / "src" / "link.js").symlink_to(self.repo / "src" / "same0.js")
        main = self.both()
        self.assertTrue(any(finding["signature_id"] == "cleanup-residue" for finding in main["findings"]))

    def test_copies_an_older_fix_kept_are_told_apart_by_history(self):
        samples.write_infected_project(self.repo)
        infected = (self.repo / INFECTED_CONFIG).read_text()
        self.write(self.repo, "pending.js", "first\n")
        self.commit(self.repo, "infected")
        self.write(self.repo, INFECTED_CONFIG, "export default {}\n")
        self.commit(self.repo, "fixed")
        self.write(self.repo, "pending.js", "second, not committed\n")
        self.keep_a_copy(INFECTED_CONFIG, infected)
        self.keep_a_copy("pending.js", "first\n")
        self.keep_a_copy("never-stored.js", "no commit holds this\n")
        self.write(self.repo, f"{ROLLBACK}/tracked.js", "tracked\n")
        self.git(self.repo, "add", "-f", f"{ROLLBACK}/tracked.js")
        self.git(self.repo, "commit", "-qm", "track one")
        main = self.both()
        self.assertTrue(any("copies an older `saw fix` kept" in note for note in main["notes"]))
        self.assertTrue(any(finding["confidence"] == "residue" for finding in main["findings"]))

    def test_what_history_stores_beyond_the_checkout_is_noted(self):
        for index in range(3):
            self.write(self.repo, "a.txt", f"{index}\n")
            self.commit(self.repo, f"change {index}")
        for branch in ("one", "two"):
            self.git(self.repo, "branch", branch)
        self.git(self.repo, "tag", "v1")
        main = self.both()
        self.assertTrue(any(note.startswith("This covers the files checked out now,") for note in main["notes"]))

    def test_a_repository_with_no_commit_cannot_say_what_was_kept(self):
        empty = self.new_repo("empty")
        self.write(empty, f"{ROLLBACK}/a.js", "kept\n")
        main = mains_result(empty, None, self.home)
        self.assertIn("could not say", main["error"])
        self.assertEqual(main, rusts_result(self.tool, empty, None, self.home))


if __name__ == "__main__":
    unittest.main()
