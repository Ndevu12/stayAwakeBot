"""saw-engine keeps saw's records only outside every git repository, as main keeps them: records
are kept in the same places, and each read and write of a record ends the same way on both."""
import importlib
import io
import os
import shutil
import stat
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from stayawake.bots.security import records
from stayawake.lib.git.run import real_git
from stayawake.utils import atomicwrite
from tests.support.records_sandbox import RecordsSandbox

git_run = importlib.import_module("stayawake.lib.git.run")

_NO_GIT_ON_MAIN = "saw: no git was found on PATH apart from a git stand-in, so saw ran no git command."
_NO_GIT_ON_RUST = ("saw: no git was found on PATH, so saw ran no git command. "
                   "Install git, then run this again; a git stand-in does not count.")
CACHES = {"outside": ("cache", "push-record/a.json"), "inside": ("repo/cache", "push-record/a.json"),
          "not-made": ("not/made/cache", "a.json"), "linked-into": ("outside/into", "a.json"),
          "record-folder-linked": ("linked-cache", "push-record/a.json"),
          "record-linked": ("record-cache", "a.json"), "record-linked-outside": ("outside-record-cache", "a.json")}


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix" and real_git(), "needs cargo and git on Unix")
class RecordsAreKeptAsMainKeepsThem(RecordsSandbox):

    def _main_kept(self, cache: Path, record: Path, within: bool) -> list:
        with mock.patch.dict(os.environ, {**self.inherited, "XDG_CACHE_HOME": str(cache)}, clear=True):
            if not within:
                return [records.kept(), records.kept(record), [{}, []]]
            with git_run.one_pass(), git_run.stalls_recorded() as stalled:
                kept = [records.kept(), records.kept(record)]
                answers = dict(git_run._UNANSWERED.get())
            return [*kept, [answers, stalled]]

    def test_records_are_kept_where_main_keeps_them(self):
        kept = {}
        for name, (cache, record) in CACHES.items():
            cache = self.root / cache
            for within in (False, True):
                with self.subTest(cache=name, within_a_pass=within):
                    main = self._main_kept(cache, cache / "saw" / record, within)
                    self.assertEqual(self._probe({"op": "kept", "path": str(cache / "saw" / record), "pass": within,
                                                  "inherited": {**self.inherited, "XDG_CACHE_HOME": str(cache)}}), main)
                    kept[name] = main[:2]
                    self._asked()
        self.assertEqual(kept, {"outside": [True, True], "inside": [False, False], "not-made": [True, True],
                                "linked-into": [False, False], "record-folder-linked": [True, False],
                                "record-linked": [True, False], "record-linked-outside": [True, True]})

    def _main_operations(self, cache: Path, record: Path, inherited: dict) -> tuple:
        def read_text() -> list:
            try:
                return [records.read_text(record), None]
            except records.NotKept as refused:
                return ["failed", str(refused)]
            except (OSError, ValueError):
                return ["failed", None]

        def not_kept() -> "str | None":
            return None if records.kept(record) else records.NOT_KEPT

        out, err = [], io.StringIO()
        records._told.clear()
        with mock.patch.dict(os.environ, {**inherited, "XDG_CACHE_HOME": str(cache)}, clear=True), \
                mock.patch.object(git_run, "_told_no_git", False), redirect_stderr(err):
            out.append(read_text())
            for link in (atomicwrite.REFUSE_A_LINK, atomicwrite.FOLLOW_A_TRUSTED_LINK):
                for step in ("read_back", "replace", "read_back"):
                    if step == "replace":
                        written, refused = records.replace(record, b"written by saw", at_a_link=link), not_kept()
                        out.append([written if written or refused else "not written", refused])
                    else:
                        raw = records.read_back(record, 64, at_a_link=link)
                        out.append([None if raw is None else raw.decode("utf-8", "replace"), not_kept()])
            out.append(read_text())
            try:
                records.make_folder(record.parent / "more")
                out.append(["made", None])
            except records.NotKept as refused:
                out.append(["failed", str(refused)])
            except OSError:
                out.append(["failed", None])
        return out, " ".join(err.getvalue().split())

    def _tree(self, root: Path) -> list:
        entries = []
        for here, folders, files in os.walk(root):
            folders[:] = [f for f in folders if f not in (".git", "bare.git", "shut", "hooks", "neutral", "bin")
                          and not (Path(here) / f).is_symlink()]
            for name in sorted(folders + files):
                path = Path(here) / name
                found = os.lstat(path)
                kind = "link" if stat.S_ISLNK(found.st_mode) else "folder" if stat.S_ISDIR(found.st_mode) else "file"
                content = (path.read_text() if kind == "file" and name != ".git"
                           else os.readlink(path).replace(str(root), "<root>") if kind == "link" else "")
                entries.append((str(path.relative_to(root)), kind, content, stat.S_IMODE(found.st_mode)))
        return sorted(entries)

    def test_each_read_and_write_of_a_record_ends_as_it_does_on_main(self):
        main_root, rust_root = self.root / "main", self.root / "rust"
        for root in (main_root, rust_root):
            self._layout(root)
        no_git = {**self.inherited, "PATH": str(self._program("none", None))}
        cases = [(name, cache, record, self.inherited) for name, (cache, record) in CACHES.items()]
        for name, cache, record, inherited in [*cases, ("no-git", "cache-no-git", "a.json", no_git)]:
            with self.subTest(cache=name):
                main, said = self._main_operations(main_root / cache, main_root / cache / "saw" / record, inherited)
                rust = self._probe({"op": "operations", "path": str(rust_root / cache / "saw" / record),
                                    "inherited": {**inherited, "XDG_CACHE_HOME": str(rust_root / cache)}})
                self.assertEqual(rust["steps"], main)
                self.assertEqual(" ".join(" ".join(rust["said"]).split()).replace(_NO_GIT_ON_RUST, _NO_GIT_ON_MAIN), said)
                refused = any(not_kept for _, not_kept in main[1:])
                self.assertEqual(said, " ".join(([_NO_GIT_ON_MAIN] if name == "no-git" else []) + [records.NOT_KEPT])
                                 if refused else "")
        self.assertEqual(self._tree(rust_root), self._tree(main_root))
        self.assertIn(("cache/saw/push-record/a.json", "file", "written by saw", 0o600), self._tree(main_root))
        self.assertEqual((main_root / "repo" / "forged.json").read_text(), "forged")


    def test_a_relative_record_is_never_kept_while_the_current_folder_is_gone(self):
        inherited = {**self.inherited, "XDG_CACHE_HOME": str(self.root / "cache")}
        (self.root / "gone-rust").mkdir()
        rust = self._probe({"op": "kept", "path": "saw/a.json", "inherited": inherited,
                            "in_removed_folder": str(self.root / "gone-rust")})
        self.assertEqual(rust[:2], [True, False])

        def main_kept() -> bool:
            with mock.patch.dict(os.environ, inherited, clear=True):
                with self.assertRaises(OSError):
                    records.kept(Path("saw/a.json"))
                return records.kept()

        self.assertTrue(self._in_a_removed_folder("gone-main", main_kept))

if __name__ == "__main__":
    unittest.main()
