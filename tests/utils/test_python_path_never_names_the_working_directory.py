#!/usr/bin/env python3
"""PATH and PYTHONPATH entries that mean the folder saw runs in reach no program saw starts, and saw
says so."""
from __future__ import annotations

import io
import os
import sys
import unittest
from contextlib import redirect_stderr

from stayawake import cli
from stayawake.utils import env, onpath
from tests.support.scratchroot import OwnTempRoot


class PythonPathNeverNamesTheWorkingDirectory(OwnTempRoot):
    def setUp(self):
        super().setUp()
        self.absolute = str(self.tmp / "lib")
        self.work = self.tmp / "work"
        self.work.mkdir()
        here = os.getcwd()
        os.chdir(self.work)
        self.addCleanup(os.chdir, here)

    def _keep_off(self, value: str, keep: str | None = None) -> tuple[list[str], str | None]:
        with env.running_in({env.PYTHONPATH: value}):
            removed = env.python_path_off_the_working_directory(keep=keep)
            return removed, os.environ.get(env.PYTHONPATH)

    def test_empty_and_relative_entries_are_removed(self):
        value = os.pathsep.join(("", self.absolute, "src", os.curdir))
        self.assertEqual(self._keep_off(value), (["", "src", os.curdir], self.absolute))

    def test_only_absolute_entries_are_left_as_they_are(self):
        self.assertEqual(self._keep_off(self.absolute), ([], self.absolute))

    def test_nothing_left_unsets_it(self):
        self.assertEqual(self._keep_off(os.pathsep), (["", ""], None))

    def test_the_folder_saw_came_from_takes_the_place_of_the_entry_that_led_to_it(self):
        (self.work / "src").mkdir()
        keep = str((self.work / "src").resolve())
        other = str(self.tmp / "other")
        value = os.pathsep.join((self.absolute, "src", other))
        self.assertEqual(self._keep_off(value, keep=keep)[1], os.pathsep.join((self.absolute, keep, other)))

    def test_the_folder_saw_came_from_stays_reachable(self):
        (self.work / "src").mkdir()
        keep = str((self.work / "src").resolve())
        self.assertEqual(self._keep_off("src", keep=keep), (["src"], keep))

    def test_a_folder_no_removed_entry_named_is_not_added(self):
        self.assertEqual(self._keep_off("src", keep=self.absolute), (["src"], None))

    def test_saw_removes_them_and_says_so_before_any_command(self):
        err = io.StringIO()
        with env.running_in({env.PYTHONPATH: os.pathsep + self.absolute}), redirect_stderr(err):
            cli._keep_search_paths_off_the_working_directory()
            self.assertEqual(os.environ.get(env.PYTHONPATH), self.absolute)
        self.assertIn("PYTHONPATH names the folder saw runs in", err.getvalue())

    def test_path_entries_that_mean_the_folder_are_removed_and_saw_says_so(self):
        err = io.StringIO()
        with env.running_in({env.PATH: os.pathsep.join(("", self.absolute, os.curdir))}), redirect_stderr(err):
            cli._keep_search_paths_off_the_working_directory()
            self.assertEqual(os.environ.get(env.PATH), self.absolute)
        self.assertIn("PATH names the folder saw runs in", err.getvalue())

    def test_an_empty_python_path_is_left_as_it_is(self):
        self.assertEqual(self._keep_off(""), ([], ""))

    def _path_off(self, value: str) -> tuple[list[str], str | None]:
        with env.running_in({env.PATH: value}):
            removed = env.path_off_the_working_directory()
            return removed, os.environ.get(env.PATH)

    def test_an_empty_path_is_removed(self):
        self.assertEqual(self._path_off("")[0], [""])

    def test_a_path_with_no_absolute_entry_left_becomes_the_system_program_folders(self):
        for value in ("", os.curdir, os.pathsep.join(("src", ""))):
            with self.subTest(value=value):
                left = self._path_off(value)[1]
                self.assertEqual(left, env.system_program_folders())
                self.assertTrue(left and all(os.path.isabs(folder) for folder in left.split(os.pathsep)))

    def test_an_empty_path_is_reported_before_any_command(self):
        err = io.StringIO()
        with env.running_in({env.PATH: ""}), redirect_stderr(err):
            cli._keep_search_paths_off_the_working_directory()
        self.assertIn("PATH names the folder saw runs in", err.getvalue())

    def test_an_empty_python_path_is_not_reported(self):
        err = io.StringIO()
        with env.running_in({env.PYTHONPATH: "", env.PATH: self.absolute}), redirect_stderr(err):
            cli._keep_search_paths_off_the_working_directory()
        self.assertEqual(err.getvalue(), "")

    _WINDOWS_ENTRIES = ("\\tools", "C:\\tools", "\\\\server\\share", "C:tools",
                        '"C:\\Program Files\\Git\\cmd"', "")

    def test_by_windows_rules_path_keeps_exactly_the_entries_the_lookup_searches(self):
        with env.running_in({env.PATH: ";".join(self._WINDOWS_ENTRIES)}):
            removed = env.path_off_the_working_directory(windows=True)
            left = os.environ.get(env.PATH).split(";")
        self.assertEqual(removed, ["\\tools", "C:tools", ""])
        for entry in self._WINDOWS_ENTRIES:
            searched: list[str] = []
            onpath.find_program("git", entry, windows=True, pathext=".EXE",
                                runnable=lambda candidate: searched.append(candidate) or False)
            with self.subTest(entry=entry):
                self.assertEqual(entry in left, bool(searched))

    def test_by_windows_rules_python_path_keeps_only_drive_and_network_folders(self):
        with env.running_in({env.PYTHONPATH: ";".join(("\\lib", "C:lib", "C:\\lib"))}):
            removed = env.python_path_off_the_working_directory(windows=True)
            self.assertEqual((removed, os.environ.get(env.PYTHONPATH)), (["\\lib", "C:lib"], "C:\\lib"))

    def test_by_windows_rules_the_system_program_folders_come_from_the_windows_folder(self):
        with env.running_in({"SystemRoot": "C:\\Windows"}):
            self.assertEqual(env.system_program_folders(windows=True), "C:\\Windows\\System32;C:\\Windows")
        with env.running_in({"SystemRoot": "\\Windows"}):
            self.assertIsNone(env.system_program_folders(windows=True))

    @unittest.skipUnless(sys.platform == "win32", "reads PATH by this system's own rules")
    def test_on_windows_a_folder_rooted_on_the_current_drive_is_removed(self):
        with env.running_in({env.PATH: os.pathsep.join(("\\tools", self.absolute))}):
            self.assertEqual(env.path_off_the_working_directory(), ["\\tools"])
            self.assertEqual(os.environ.get(env.PATH), self.absolute)

    def test_an_absolute_entry_that_is_the_working_folder_is_removed(self):
        here = str(self.work.resolve())
        self.assertEqual(self._keep_off(os.pathsep.join((here, self.absolute))), ([here], self.absolute))

    def test_an_absolute_entry_inside_the_working_folder_is_removed(self):
        (self.work / "src").mkdir()
        inside = str((self.work / "src").resolve())
        self.assertEqual(self._keep_off(os.pathsep.join((inside, self.absolute))), ([inside], self.absolute))

    def test_the_folder_saw_came_from_stays_inside_the_working_folder(self):
        (self.work / "src").mkdir()
        keep = str((self.work / "src").resolve())
        self.assertEqual(self._keep_off(keep, keep=keep), ([], keep))

    def test_run_from_the_home_folder_only_the_home_folder_itself_is_removed(self):
        here = str(self.work.resolve())
        (self.work / "lib").mkdir()
        mine = str((self.work / "lib").resolve())
        home = {"HOME": here, "USERPROFILE": here}
        with env.running_in({env.PYTHONPATH: os.pathsep.join((here, mine)), **home}):
            removed = env.python_path_off_the_working_directory()
            self.assertEqual((removed, os.environ.get(env.PYTHONPATH)), ([here], mine))

    def test_by_windows_rules_a_bare_share_root_is_not_a_folder(self):
        with env.running_in({env.PATH: ";".join(("\\\\", "C:\\tools", "//", "///", "\\\\server\\share"))}):
            removed = env.path_off_the_working_directory(windows=True)
            left = os.environ.get(env.PATH)
        self.assertEqual((removed, left), (["\\\\", "//", "///"], "C:\\tools;\\\\server\\share"))

    def test_saw_says_nothing_when_there_is_nothing_to_remove(self):
        err = io.StringIO()
        with env.running_in({env.PYTHONPATH: self.absolute, env.PATH: self.absolute}), redirect_stderr(err):
            cli._keep_search_paths_off_the_working_directory()
        self.assertEqual(err.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
