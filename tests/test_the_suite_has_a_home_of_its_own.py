"""The test suite runs in a home of its own, never the operator's."""

import os
import subprocess
import unittest
from unittest import mock
from pathlib import Path

from stayawake.bots.security import watchrecord
from stayawake.bots.security.hygiene import mechanism
from stayawake.bots.security.hygiene.autorun import provenance
from stayawake.lib.git import runs_directly
from tests.support import isolation

try:
    import pwd
except ImportError:
    pwd = None

class TheSuiteHasAHomeOfItsOwn(unittest.TestCase):

    def _home(self) -> Path:
        return Path(os.environ["HOME"])

    def test_the_home_is_a_test_home_and_not_the_operators(self):
        home = self._home()
        self.assertTrue(home.name.startswith(isolation.PREFIX), home)
        self.assertNotEqual(home, isolation.REAL_HOME)
        self.assertEqual(Path.home(), home)
        for name in ("XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
            self.assertTrue(Path(os.environ[name]).is_relative_to(home), name)

    def test_no_variable_names_git_settings(self):
        self.assertEqual(set(isolation.GIT_SETTINGS_VARIABLES), set(runs_directly.tables()["settings_variables"]))
        self.assertEqual([name for name in isolation.GIT_SETTINGS_VARIABLES if name in os.environ], [])

    def test_a_global_git_setting_lands_in_the_test_home(self):
        if "GIT_CONFIG_GLOBAL" in os.environ or not self._home().name.startswith(isolation.PREFIX):
            self.fail("git's global config is not in a test home, so this test does not write to it")
        subprocess.run(["git", "config", "--global", "saw.isolation", "held"], check=True)
        self.assertIn("held", (self._home() / ".gitconfig").read_text())

    def test_the_home_is_an_ordinary_place_for_a_users_files(self):
        self.assertFalse(mechanism._under_scratch(self._home()), self._home())
        self.assertEqual(provenance.classify_path(str(self._home() / "program")), "unknown")
        if os.name == "posix":
            self.assertFalse(isolation._others_can_write(self._home()), self._home())

    def test_the_home_holds_after_a_test_stops_every_patch(self):
        mock.patch.stopall()
        self.assertTrue(Path.home().name.startswith(isolation.PREFIX), Path.home())
        self.assertNotIn("GIT_CONFIG_GLOBAL", os.environ)
        if pwd is not None:
            self.assertEqual(Path(pwd.getpwuid(os.getuid()).pw_dir), self._home())

    @unittest.skipIf(pwd is None, "this platform has no account database")
    def test_the_account_database_names_the_test_home(self):
        self.assertEqual(Path(pwd.getpwuid(os.getuid()).pw_dir), self._home())
        self.assertTrue(watchrecord.shared_folder().is_relative_to(self._home()))


if __name__ == "__main__":
    unittest.main()
