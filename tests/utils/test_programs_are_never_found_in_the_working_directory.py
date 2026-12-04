#!/usr/bin/env python3
"""saw finds a program on PATH only in absolute folders, never in the folder it runs in."""
from __future__ import annotations

import io
import os
import shutil
import stat
import sys
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.mcp import launch
from stayawake.bots.security.dependencies.external import base as external
from stayawake.lib import auth
from stayawake.utils import onpath, own_command, pager
from tests.support.scratchroot import OwnTempRoot

_PATHEXT = ".COM;.EXE;.BAT;.CMD"


def _windows_lookup(name: str, path: str, present: set[str]) -> str | None:
    """Look `name` up under Windows' rules, where file names match whatever their case."""
    files = {candidate.casefold() for candidate in present}
    found = onpath.find_program(name, path, windows=True, pathext=_PATHEXT,
                                runnable=lambda candidate: candidate.casefold() in files)
    return found.casefold() if found else None


class WindowsRules(unittest.TestCase):
    """Windows' rules, checked on any system."""

    def test_a_folder_that_depends_on_where_saw_runs_is_skipped(self):
        for folder in ("", ".", ".\\bin", "bin", "C:bin"):
            with self.subTest(folder=folder):
                present = {folder.rstrip("\\/") + "\\saw-mcp.exe"}
                self.assertIsNone(_windows_lookup("saw-mcp", folder, present))

    def test_an_absolute_folder_is_searched_with_each_extension(self):
        present = {"C:\\Tools\\saw-mcp.exe"}
        self.assertEqual(_windows_lookup("saw-mcp", ".;C:\\Tools;", present), "c:\\tools\\saw-mcp.exe")
        self.assertEqual(_windows_lookup("saw-mcp.exe", '"C:\\Tools"', present), "c:\\tools\\saw-mcp.exe")
        self.assertEqual(_windows_lookup("gh", "\\\\server\\share", {"\\\\server\\share\\gh.exe"}),
                         "\\\\server\\share\\gh.exe")

    def test_a_relative_path_is_refused_and_an_absolute_one_is_checked(self):
        self.assertIsNone(_windows_lookup(".\\saw-mcp", "C:\\Tools", {".\\saw-mcp.exe"}))
        self.assertEqual(_windows_lookup("C:\\Tools\\saw-mcp", "", {"C:\\Tools\\saw-mcp.exe"}),
                         "c:\\tools\\saw-mcp.exe")


class ThisSystem(OwnTempRoot):
    """The lookup saw runs, on the system the test runs on."""

    def setUp(self):
        super().setUp()
        self.repo = self.tmp / "repo"
        self.bin = self.tmp / "bin"
        self.repo.mkdir()
        self.bin.mkdir()
        here = os.getcwd()
        os.chdir(self.repo)
        self.addCleanup(os.chdir, here)

    def _program(self, folder: Path, name: str) -> Path:
        program = folder / (name + (".exe" if sys.platform == "win32" else ""))
        program.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        program.chmod(program.stat().st_mode | stat.S_IXUSR)
        return program

    def test_a_program_in_the_folder_saw_runs_in_is_not_found(self):
        self._program(self.repo, "saw-mcp")
        for path in ("", os.pathsep, os.curdir, str(self.bin)):
            with self.subTest(path=path), mock.patch.dict(os.environ, {"PATH": path}):
                self.assertIsNone(onpath.program_on_path("saw-mcp"))

    def test_a_program_in_an_absolute_folder_is_found(self):
        program = self._program(self.bin, "saw-mcp")
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join(("", str(self.bin)))}):
            self.assertEqual(Path(onpath.program_on_path("saw-mcp")), program)

    def test_the_session_binary_is_never_taken_from_the_folder(self):
        self._program(self.repo, "saw-mcp")
        with mock.patch.dict(os.environ, {"PATH": str(self.bin)}), \
                mock.patch.object(launch, "_packaged", return_value=None), \
                mock.patch.object(sys, "argv", [str(self.bin / "saw")]):
            self.assertIsNone(launch.session_binary())

    def test_a_relative_start_path_names_no_folder(self):
        self._program(self.repo, "saw-mcp")
        for started_as in ("-c", "", "saw", os.path.join(os.curdir, "saw")):
            with self.subTest(started_as=started_as), mock.patch.object(sys, "argv", [started_as]):
                self.assertIsNone(own_command.started_from())
                self.assertIsNone(launch._beside_saw(("saw-mcp",)))

    def test_only_a_program_named_saw_is_the_saw_started_from(self):
        module_file = self.tmp / "stayawake" / "__main__.py"
        saw = self.bin / "saw"
        for started_as, expected in ((str(module_file), None), (str(saw), str(saw)),
                                     (str(self.bin / "stayawake"), str(self.bin / "stayawake"))):
            with self.subTest(started_as=started_as), mock.patch.object(sys, "argv", [started_as]):
                self.assertEqual(own_command.started_from(), expected)

    @unittest.skipUnless(sys.platform == "win32", "cmd.exe's current-folder search is Windows' own")
    def test_on_windows_a_pager_in_the_folder_is_never_run(self):
        marker = self.tmp / "paged"
        (self.repo / "less.bat").write_text(f"@echo off\r\necho planted> \"{marker}\"\r\n", encoding="utf-8")
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"PATH": str(self.bin), "LINES": "5", "PAGER": "less -R"}):
            pager.page("line\n" * 50, enabled=True, out=out)
        self.assertFalse(marker.exists())
        self.assertEqual(out.getvalue(), "line\n" * 50)

    @unittest.skipUnless(sys.platform == "win32", "the current-folder search is Windows' own")
    def test_on_windows_the_folder_shutil_would_search_is_not_searched(self):
        self._program(self.repo, "saw-mcp")
        with mock.patch.dict(os.environ, {"PATH": str(self.bin)}):
            if shutil.which("saw-mcp") is None:
                self.skipTest("this Windows does not search the current folder")
            self.assertIsNone(onpath.program_on_path("saw-mcp"))


@unittest.skipIf(sys.platform == "win32", "the programs here are shell scripts")
class ProgramsSawStartsComeFromTheFolderItFound(OwnTempRoot):
    """A program saw starts by name is the one found in an absolute PATH folder, never a same-named
    one in the folder saw or the program runs in, even with that folder named on PATH."""

    def setUp(self):
        super().setUp()
        self.repo = self.tmp / "repo"
        self.bin = self.tmp / "bin"
        self.repo.mkdir()
        self.bin.mkdir()
        here = os.getcwd()
        os.chdir(self.repo)
        self.addCleanup(os.chdir, here)
        patched = mock.patch.dict(os.environ, {"PATH": os.pathsep.join(("", os.curdir, str(self.bin)))})
        patched.start()
        self.addCleanup(patched.stop)

    def _both(self, name: str) -> None:
        for folder, said in ((self.repo, "planted"), (self.bin, "real")):
            program = folder / name
            program.write_text(f"#!/bin/sh\necho {said}\n", encoding="utf-8")
            program.chmod(program.stat().st_mode | stat.S_IXUSR)

    def test_the_resolved_command_names_the_absolute_program(self):
        self._both("tool")
        self.assertEqual(onpath.resolved(["tool", "--flag"]), [str(self.bin / "tool"), "--flag"])

    def test_a_program_only_the_folder_has_is_missing(self):
        (self.repo / "only-here").write_text("#!/bin/sh\n", encoding="utf-8")
        with self.assertRaises(FileNotFoundError):
            onpath.resolved(["only-here"])

    def test_the_github_token_comes_from_the_real_gh(self):
        self._both("gh")
        self.assertEqual(auth.gh_token(), "real")

    def test_a_pager_under_windows_rules_starts_by_the_path_found(self):
        (self.repo / "less").write_text("#!/bin/sh\necho planted\n", encoding="utf-8")
        (self.repo / "less").chmod(0o755)
        with self.assertRaises(FileNotFoundError):
            pager._start_pager("less -R", windows=True)
        self._both("less")
        started = pager._start_pager('"less" -R', windows=True)
        self.addCleanup(started.wait)
        self.assertEqual(started.args, [str(self.bin / "less"), "-R"])

    def test_a_pager_that_cannot_run_keeps_the_text(self):
        (self.bin / "not-runnable").write_text("#!/bin/sh\n", encoding="utf-8")
        for named in ("no-such-pager", 'less "unclosed', str(self.bin / "not-runnable"), str(self.bin)):
            with self.subTest(pager=named), mock.patch.dict(os.environ, {"LINES": "5", "PAGER": named}):
                out = io.StringIO()
                pager.page("line\n" * 50, enabled=True, out=out)
                self.assertEqual(out.getvalue(), "line\n" * 50)

    def test_an_external_auditor_runs_from_its_folder_not_the_scanned_one(self):
        self._both("osv-scanner")
        self.assertEqual(external.run_tool(["osv-scanner"], self.repo), "real\n")


if __name__ == "__main__":
    unittest.main()
