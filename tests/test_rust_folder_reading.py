"""The engine reads a folder as main's scan reads a repository: the same files, bytes, text and
windows, and the same read errors and notes."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from stayawake.bots.security.targets.base import ScanOptions, Target
from tests.support import folder_reading_cases as cases
from tests.support.rust_probe import built_example


def mains_reading(request: dict) -> dict:
    """Read a folder as main does. Takes the request the probe is sent. Returns what main read."""
    include_only = request["include_only"]
    target = Target(request["root"], "folder", ScanOptions(exclude_dirs=set(request["exclude_dirs"]),
                                                           max_file_bytes=request["max_file_bytes"]),
                    include_only=tuple(include_only) if include_only is not None else None, within=request["within"])
    files = list(target.iter_files())
    reads = []
    for kind, name, *limit in request["reads"]:
        if kind == "bytes":
            raw = target.read_bytes(name, limit[0])
            reads.append(None if raw is None else raw.hex())
        elif kind == "text":
            reads.append(target.read_text(name))
        elif kind == "windows":
            reads.append([[offset, text] for offset, text in target.read_source_windows(name)])
        else:
            reads.append(list(target.unnarrowed().iter_files()))
    return {"files": files, "reads": reads, "read_errors": target.read_errors,
            "coverage_notes": target.coverage_notes, "pruned": sorted(target.pruned_dirs)}


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class FolderReadingMatchesMain(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-engine", "folder_probe")

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="folder-reading-")).resolve()
        self.addCleanup(shutil.rmtree, self.work, True)
        self.root = cases.build_tree(self.work)
        self.addCleanup(cases.release, self.root)

    def compare(self, max_file_bytes: int = 2_000_000, within: str | None = None,
                include_only: list[str] | None = None) -> dict:
        request = {"root": str(self.root), "within": within, "include_only": include_only,
                   "exclude_dirs": ["node_modules", "dist"], "max_file_bytes": max_file_bytes, "reads": []}
        listed = mains_reading(request)["files"]
        request["reads"] = cases.every_read(listed) + ([["unnarrowed", ""]] if include_only is not None else [])
        main = mains_reading(request)
        rust = json.loads(subprocess.run([str(self.tool)], input=json.dumps(request), capture_output=True,
                                         text=True, check=True).stdout)
        for part in ("files", "read_errors", "coverage_notes", "pruned"):
            self.assertEqual(rust[part], main[part], part)
        for read, rust_answer, main_answer in zip(request["reads"], rust["reads"], main["reads"]):
            self.assertEqual(rust_answer, main_answer, read)
        self.assertEqual(len(rust["reads"]), len(main["reads"]))
        return main

    def test_the_whole_folder_reads_as_main_reads_it(self):
        main = self.compare()
        self.assertIn("big.js", main["files"])
        self.assertIn("`keys.js` points at a sensitive file outside this folder, so its content was not read "
                      "into this report.", main["coverage_notes"])
        if cases.permissions_hold():
            self.assertIn("locked/: PermissionError", main["read_errors"])
            self.assertIn("unreadable.js: PermissionError", main["read_errors"])

    def test_a_small_size_limit_reads_heads_tails_and_windows_as_main_reads_them(self):
        main = self.compare(max_file_bytes=cases.SMALL_LIMIT)
        windows = main["reads"][main["files"].index("big.bin") * 4 + 3]
        self.assertGreater(len(windows), 1)

    def test_a_walk_from_a_folder_inside_reads_as_main_reads_it(self):
        self.assertEqual(self.compare(within="sub")["files"], ["sub/b.py", "sub/deeper/c.md"])

    def test_a_narrowed_reading_and_its_reading_in_full_read_as_main_reads_them(self):
        self.compare(include_only=["a.js", "sub/b.py", "missing.js"])

    def test_a_narrowed_name_written_another_way_reads_the_file_main_reads(self):
        written = ["keys.js/", "keys.js//", "./keys.js", "keys.js/.", "a.js/", "./a.js", "sub//b.py",
                   "sub/./b.py", str(self.root / "keys.js"), str(self.root / "a.js")]
        for limit in (2_000_000, 8):
            main = self.compare(max_file_bytes=limit, include_only=written)
            self.assertNotIn("PRIVATE KEY", json.dumps(main["reads"]))

    @unittest.skipUnless(cases.names_need_not_be_text(), "this system keeps every file name as text")
    def test_a_name_that_is_not_text_reads_as_main_reads_it_walked_or_narrowed(self):
        exact = os.fsdecode(b"pay\xffload.js")
        (self.root / exact).write_text(cases.TEXT)
        written_alike = [os.fsdecode(b"pay\xfeload.js"), "pay\ufffdload.js"]
        for name in written_alike:
            cases.write(self.root, name, f"// {name.encode('utf-8', 'surrogateescape').hex()}\n")
        settings = os.fsdecode(b"dir\xff/.vscode/settings.json")
        beside = os.fsdecode(b"dir\xff/.vscode/tasks.json")
        cases.write(self.root, settings, "{}")
        cases.write(self.root, beside, '{"version": "2.0.0", "tasks": []}')
        cases.write(self.root, os.fsdecode(b"dir\xfe/.vscode/tasks.json"), "a folder named alike")
        cases.write(self.root, cases.shown(beside), "a file named alike")
        for include_only in (None, [exact, *written_alike, settings, "a.js", "keys.js"]):
            request = {"root": str(self.root), "within": None, "include_only": include_only,
                       "exclude_dirs": ["node_modules", "dist"], "max_file_bytes": 2_000_000, "reads": []}
            request["reads"] = cases.every_read(mains_reading(request)["files"]) + [["text", beside]]
            main = mains_reading(request)
            sent = dict(request, include_only=None if include_only is None else [cases.sent(n) for n in include_only],
                        reads=[[kind, cases.sent(name), *rest] for kind, name, *rest in request["reads"]])
            rust = json.loads(subprocess.run([str(self.tool)], input=json.dumps(sent), capture_output=True,
                                             text=True, check=True).stdout)
            self.assertIn(cases.sent(exact), rust["files"])
            self.assertEqual(rust["files"], [cases.sent(name) for name in main["files"]])
            self.assertEqual(rust["read_errors"], [cases.shown(error) for error in main["read_errors"]])
            self.assertEqual(rust["coverage_notes"], main["coverage_notes"])
            self.assertEqual(len(rust["reads"]), len(main["reads"]))
            for read, rust_answer, main_answer in zip(request["reads"], rust["reads"], main["reads"]):
                self.assertEqual(rust_answer, main_answer, cases.shown(str(read)))
            for name in written_alike:
                self.assertIn(name.encode("utf-8", "surrogateescape").hex(), json.dumps(rust["reads"]))

if __name__ == "__main__":
    unittest.main()
