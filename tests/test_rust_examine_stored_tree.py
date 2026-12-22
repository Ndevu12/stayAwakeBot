"""The engine reads a repository with no working tree from the files its HEAD holds, and finds and
records there what main's scan of the same repository finds and records."""
import json
import os
import shutil
import stat
import subprocess
import unittest
from pathlib import Path

from tests.support import samples
from tests.support.examination import mains_result, rusts_result
from tests.support.tracked_left_out import without_tracked_left_out

TRACKED_KIT = "node_modules/kit/"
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
        rust, self.dropped = without_tracked_left_out(main, rust, TRACKED_KIT)
        self.assertEqual(main, rust)
        return main

    def test_findings_in_the_files_head_holds_match_main(self):
        samples.write_infected_project(self.work / "app")
        self.write(self.work, "node_modules/kit/index.js", samples.loader_line() + "\n")
        self.write(self.work, "docs/notes.md", "plain notes\n")
        (self.work / "linked.js").symlink_to("app")
        main = self.both(self.bare_copy())
        self.assertTrue(main["findings"])
        self.assertTrue(self.dropped, "the engine found nothing in the tracked node_modules/kit main leaves out")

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


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class AStoredFileGitCannotReadIsAGap(GitSandbox):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.reader = built_example("saw-engine", "stored_read_probe")

    def setUp(self):
        super().setUp()
        self.work = self.new_repo("work")

    def bare_copy(self) -> Path:
        """Commit the work repository and clone it with no working tree. Returns the clone."""
        self.commit(self.work, "files")
        bare = self.root / "stored.git"
        self.git(self.root, "clone", "-q", "--bare", str(self.work), str(bare))
        return self.owned(bare)

    def read(self, root: Path, name: str, limit: int) -> dict:
        """Read one stored file's first bytes with the engine. Takes the repository, the name and how
        many bytes. Returns the bytes in hex or None, and what could not be read."""
        request = {"root": str(root), "name": name, "limit": limit}
        return json.loads(subprocess.run([str(self.reader)], input=json.dumps(request), capture_output=True, text=True,
                                         check=True).stdout)

    def marker_program(self, name: str) -> tuple[Path, Path]:
        """Write a program that leaves a marker when it runs. Takes its name. Returns it and the marker."""
        program, marker = self.root / name, self.root / f"{name}-ran"
        program.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 1\n")
        program.chmod(program.stat().st_mode | stat.S_IXUSR)
        return program, marker

    def test_a_stored_file_git_stops_reading_part_way_is_recorded_unread(self):
        self.write(self.work, "kept.js", "let kept = 1;\n" * 400)
        self.write(self.work, "broken.js", os.urandom(3_000).hex() + "\n")
        bare = self.bare_copy()
        blob = self.git(bare, "rev-parse", "HEAD:broken.js").strip()
        stored = bare / "objects" / blob[:2] / blob[2:]
        whole = stored.read_bytes()
        stored.unlink()
        stored.write_bytes(whole[: len(whole) // 2])
        self.assertIn("blob", self.git(bare, "cat-file", "-t", blob))
        self.assertNotEqual(self.git_may_fail(bare, "cat-file", "blob", blob).returncode, 0)
        kept = self.read(bare, "kept.js", 10)
        self.assertEqual((bytes.fromhex(kept["bytes"]), kept["read_errors"]), (b"let kept =", []))
        broken = self.read(bare, "broken.js", 10)
        self.assertIsNone(broken["bytes"])
        self.assertTrue(any("broken.js" in error for error in broken["read_errors"]), broken)

    @unittest.skipUnless(os.name == "posix", "runs a program as git's upload-pack")
    def test_a_blob_a_partial_clone_lacks_starts_no_fetch_and_is_recorded_unread(self):
        self.write(self.work, "app.js", "let app = 1;\n" * 400)
        self.commit(self.work, "files")
        self.git(self.work, "config", "uploadpack.allowFilter", "true")
        partial = self.owned(self.root / "partial.git")
        self.git(self.root, "clone", "-q", "--bare", "--filter=blob:none", f"file://{self.work}", str(partial))
        blob = self.git(partial, "rev-parse", "HEAD:app.js").strip()
        program, marker = self.marker_program("upload-pack")
        self.git(partial, "config", "remote.origin.uploadpack", str(program))
        self.git(partial, "config", "protocol.file.allow", "always")
        read = self.read(partial, "app.js", 10)
        self.assertIsNone(read["bytes"])
        self.assertTrue(any("app.js" in error for error in read["read_errors"]), read)
        self.assertFalse(marker.exists(), "git fetched the missing blob")
        lazy = {key: value for key, value in os.environ.items() if key not in ("GIT_NO_LAZY_FETCH", "GIT_ALLOW_PROTOCOL")}
        subprocess.run(["git", "-C", str(partial), "cat-file", "-s", blob], env=lazy, capture_output=True,
                       stdin=subprocess.DEVNULL, timeout=60)
        self.assertTrue(marker.exists(), "the fixture's promisor never fetches")


if __name__ == "__main__":
    unittest.main()
