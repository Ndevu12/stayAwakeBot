"""The Rust puts the editor controls in place as main's `saw harden` does: the same settings files
written, the same record kept and the same outcome for each editor, on the same prepared home."""
import os
import shutil
import unittest

from stayawake.bots.security.harden import settings as editorsettings
from tests.support.harden_homes import HardenHomeCase, stopped_or

RISKY = """{
  // my settings
  "editor.fontSize": 14,
  "task.allowAutomaticTasks": "on",
  "chat.tools.terminal.autoApprove": {"rm": true, "ls": true, "/.*/": true}
}
"""
SETTINGS = {
    "risky": RISKY,
    "empty": "{}",
    "blank object with a comment": "{\n  // nothing yet\n}",
    "already correct": '{"task.allowAutomaticTasks": "off", "security.workspace.trust.startupPrompt": "always",\n'
                       ' "security.workspace.trust.emptyWindow": false}\n',
    "trust off": '{\n\t"security.workspace.trust.enabled": false,\n\t"security.workspace.trust.untrustedFiles": "open"\n}',
    "trailing comma": '{\n    "a": 1,\n}\n',
    "no final newline": '{"a": [1, 2]}',
    "crlf": '{\r\n  "task.allowAutomaticTasks": "on"\r\n}\r\n',
    "byte order mark": '﻿{"task.allowAutomaticTasks": "on"}',
    "comment before a key": '{\n/* é */ "a": 1\n}',
    "unicode indent": '{\n　"a": 1\n}',
    "duplicated key": '{"task.allowAutomaticTasks": "on", "x": {"task.allowAutomaticTasks": "on"}}',
    "blanket approval": '{"chat.tools.terminal.autoApprove": true}',
    "nested approval": '{"chat.tools.terminal.autoApprove": {"curl": {"approve": true, "matchCommandLine": true}}}',
    "named approvals": '{"chat.tools.terminal.autoApprove": {"git status": true, "npm test": true}}',
    "array": "[]",
    "not json": "{ this is not",
    "nan beside": '{"n": NaN, "task.allowAutomaticTasks": "on"}',
    "number equal across types": '{"one": 1, "task.allowAutomaticTasks": "on"}',
    "not utf-8": b'{"a": "\xff"}',
}


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class PuttingTheEditorControlsInPlaceMatchesMain(HardenHomeCase):

    def put_in_place(self):
        def main():
            done = editorsettings.put_in_place()
            return {"outcomes": [[o.name, str(o.path), o.state, o.detail] for o in done.outcomes],
                    "settled": done.settled, "changed": done.changed}
        return self.assert_same(lambda: stopped_or(self.in_main(main)),
                                lambda: stopped_or(self.probe({"ask": "put_in_place", "env": self.environment})))

    def test_each_kind_of_settings_file(self):
        for name, settings in SETTINGS.items():
            with self.subTest(name):
                for child in self.home.iterdir():
                    shutil.rmtree(child) if child.is_dir() else child.unlink()
                shutil.rmtree(self.root / "prepared", ignore_errors=True)
                self.editor("Code", settings)
                self.put_in_place()

    def test_several_editors_and_profiles(self):
        self.editor("Code", RISKY, 0o600)
        self.editor("Cursor", '{"task.allowAutomaticTasks": "off"}')
        self.write(".config/Code/User/profiles/work/settings.json", '{\n  "a": true\n}\n')
        self.write(".config/Code/User/profiles/work/profile.json", '{"name": "Work"}')
        main = self.put_in_place()
        self.assertTrue(main[0]["changed"])

    def test_a_settings_file_behind_a_link_is_not_written(self):
        target = self.write("dotfiles/settings.json", RISKY)
        settings = self.editor("Code", "{}")
        settings.unlink()
        settings.symlink_to(target)
        self.put_in_place()

    def test_a_record_already_holding_changes_keeps_them(self):
        self.editor("Code", RISKY)
        self.record({"version": 1, "entries": [{"path": "/x", "key": "k", "at": ["k"], "was": 1.5e300}, "dropped",
                                               {"path": "/y", "key": "é", "was": None, "extra": [1, 2.0, True]}]})
        self.put_in_place()

    def test_an_unreadable_record_leaves_the_change_unrecorded(self):
        self.editor("Code", RISKY)
        self.record("{not json")
        self.put_in_place()

    def test_a_given_back_note_is_taken_away(self):
        self.editor("Code", RISKY)
        self.write(".local/state/saw/editor-controls-given-back", "given back\n", 0o600)
        self.put_in_place()

    def test_a_given_back_note_that_is_a_folder_stops_the_pass(self):
        self.editor("Code", RISKY)
        (self.home / ".local/state/saw/editor-controls-given-back").mkdir(parents=True)
        main = self.put_in_place()
        self.assertEqual(main[0], {"stopped": True})


if __name__ == "__main__":
    unittest.main()
