"""The Rust `saw hook install` leaves the global git settings file untouched when nothing in it would change: a
second install keeps the file's bytes and its modification time, and a setting that went away is written again."""
import os
import shutil
import time
import unittest

from tests.test_rust_hook_install import HookCommandParity


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class AnUnchangedSettingIsNotWrittenAgain(HookCommandParity):

    def test_a_second_install_leaves_the_global_settings_file_untouched(self):
        _, home = self.homes("settings-unchanged")
        self.assertEqual(self.rusts(home, "install")[2], 0)
        settings = home / ".gitconfig"
        before = (settings.read_bytes(), settings.stat().st_mtime_ns)
        self.assertIn(b"templateDir", before[0])
        time.sleep(0.05)
        self.assertEqual(self.rusts(home, "install")[2], 0)
        self.assertEqual((settings.read_bytes(), settings.stat().st_mtime_ns), before)

    def test_a_changed_template_folder_is_written_again(self):
        _, home = self.homes("settings-changed")
        self.assertEqual(self.rusts(home, "install")[2], 0)
        settings = home / ".gitconfig"
        self.git(home, "config", "--global", "init.templateDir", str(home / "elsewhere"))
        self.git(home, "config", "--global", "--unset", "init.templateDir")
        self.assertEqual(self.rusts(home, "install")[2], 0)
        self.assertIn(b"templateDir", settings.read_bytes())


if __name__ == "__main__":
    unittest.main()
