"""saw-engine names a pushed version and a repository's push record the same way main does."""
import os
import shutil
import unittest
from pathlib import Path

from stayawake.bots.security import push_record
from tests.support.push_record_sandbox import PushRecordSandbox


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class ThePushRecordNamesMatchMain(PushRecordSandbox):

    def test_a_version_key_and_a_record_path_are_main_s(self):
        versions = (("a.js", "abc"), ("dir/\u00fc.js", "abc"), ("\udc80x", "o"), ("\U0001f600", "o"),
                    ("\ud800", "o"), ("\udc7f", "o"), ("a", "\udc80"))
        for path, oid in versions:
            with self.subTest(path=path, oid=oid):
                try:
                    main = push_record.version_key(path, oid)
                except UnicodeEncodeError:
                    main = None
                self.assertEqual(self._probe([{"op": "version_key", "path": path, "oid": oid}])[0], main)
        cache = self.root / "named"
        (self.root / "linked-git").symlink_to(self.git_dir)
        for git_dir in (str(self.git_dir), str(self.root / "linked-git"), str(self.root / "not" / "made"),
                        f"{self.root}/./a\0b", f"{self.root}/\udc80dir"):
            with self.subTest(git_dir=git_dir):
                rust = self._probe([{"op": "record_path", "git_dir": git_dir, "inherited": self._env(cache)}])[0]
                self.assertEqual(rust, str(self._where_named(cache, Path(git_dir))))
        main_folder, rust_folder = self.root / "gone-main", self.root / "gone-rust"
        rust_folder.mkdir()
        rust = self._probe([{"op": "record_path", "git_dir": "rel/x", "inherited": self._env(cache),
                             "in_removed_folder": str(rust_folder)}])[0]
        back = os.getcwd()
        main_folder.mkdir()
        os.chdir(main_folder)
        try:
            os.rmdir(main_folder)
            self.assertEqual(rust, str(self._where_named(cache, Path("rel/x"))))
        finally:
            os.chdir(back)


if __name__ == "__main__":
    unittest.main()
