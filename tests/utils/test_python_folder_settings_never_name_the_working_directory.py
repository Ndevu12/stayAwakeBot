#!/usr/bin/env python3
"""Python's folder settings that mean the folder saw runs in reach no program saw starts and are
reported, and saw's own later imports stop using the folders it removed."""
from __future__ import annotations

import io
import os
import sys
import unittest
from contextlib import redirect_stderr

from stayawake import cli
from stayawake.utils import env, own_imports
from tests.support.scratchroot import OwnTempRoot


class PythonFolderSettingsNeverNameTheWorkingDirectory(OwnTempRoot):
    def setUp(self):
        super().setUp()
        self.outside = str((self.tmp / "outside").resolve())
        self.work = self.tmp / "work"
        (self.work / "inside").mkdir(parents=True)
        self.inside = str((self.work / "inside").resolve())
        here = os.getcwd()
        os.chdir(self.work)
        self.addCleanup(os.chdir, here)
        saved_path, saved_prefix = list(sys.path), sys.pycache_prefix
        self.addCleanup(setattr, sys, "pycache_prefix", saved_prefix)
        self.addCleanup(sys.path.__setitem__, slice(None), saved_path)

    def _unset(self, settings: dict[str, str]) -> tuple[dict[str, str], dict[str, str | None]]:
        with env.running_in(settings):
            unset = env.python_folder_settings_off_the_working_directory()
            return unset, {name: os.environ.get(name) for name in settings}

    def test_a_relative_or_working_folder_setting_is_unset(self):
        for value in ("local", os.curdir, "inside"):
            for name in env.PYTHON_FOLDER_SETTINGS:
                with self.subTest(name=name, value=value):
                    self.assertEqual(self._unset({name: value}), ({name: value}, {name: None}))

    def test_an_absolute_setting_inside_the_working_folder_is_unset(self):
        self.assertEqual(self._unset({env.PYTHONUSERBASE: self.inside}),
                         ({env.PYTHONUSERBASE: self.inside}, {env.PYTHONUSERBASE: None}))

    def test_an_absolute_setting_outside_it_and_an_empty_one_stay(self):
        settings = {env.PYTHONUSERBASE: self.outside, env.PYTHONHOME: "", env.PYTHONPYCACHEPREFIX: self.outside}
        self.assertEqual(self._unset(settings), ({}, settings))

    def test_a_python_home_with_a_relative_exec_prefix_is_unset(self):
        value = os.pathsep.join((self.outside, "lib"))
        self.assertEqual(self._unset({env.PYTHONHOME: value}), ({env.PYTHONHOME: value}, {env.PYTHONHOME: None}))

    def test_saw_says_which_setting_it_removed_before_any_command(self):
        err = io.StringIO()
        with env.running_in({env.PYTHONUSERBASE: "local", env.PATH: self.outside}), redirect_stderr(err):
            cli._keep_search_paths_off_the_working_directory()
            self.assertIsNone(os.environ.get(env.PYTHONUSERBASE))
        self.assertIn("PYTHONUSERBASE names the folder saw runs in ('local')", err.getvalue())

    def test_saw_stops_reading_bytecode_from_a_cache_folder_it_removed(self):
        sys.pycache_prefix = "cache"
        with env.running_in({env.PYTHONPYCACHEPREFIX: "cache", env.PATH: self.outside}), redirect_stderr(io.StringIO()):
            cli._keep_search_paths_off_the_working_directory()
        self.assertIsNone(sys.pycache_prefix)

    def test_saw_stops_importing_from_a_python_path_entry_it_removed(self):
        (self.work / "src").mkdir()
        planted = str((self.work / "src").resolve())
        sys.path.insert(0, planted)
        with env.running_in({env.PYTHONPATH: "src", env.PATH: self.outside}), redirect_stderr(io.StringIO()):
            cli._keep_search_paths_off_the_working_directory()
        self.assertNotIn(planted, sys.path)


class OwnImportsForgetFolders(OwnTempRoot):
    def test_only_the_folder_itself_is_forgotten_under_any_spelling(self):
        folder, venv = self.tmp / "work", self.tmp / "work" / ".venv" / "site-packages"
        venv.mkdir(parents=True)
        path = [str(folder) + os.sep, str(venv), str(self.tmp)]
        removed = own_imports.forget_folders([str(folder)], path=path)
        self.assertEqual((removed, path), ([str(folder) + os.sep], [str(venv), str(self.tmp)]))

    def test_the_folder_saw_came_from_is_never_forgotten(self):
        path = [str(self.tmp)]
        self.assertEqual(own_imports.forget_folders([str(self.tmp)], keep=str(self.tmp), path=path), [])
        self.assertEqual(path, [str(self.tmp)])


if __name__ == "__main__":
    unittest.main()
