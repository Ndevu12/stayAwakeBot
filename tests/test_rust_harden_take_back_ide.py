"""The Rust takes the editor controls back as main does: `saw harden --take-back --ide` prints, exits
and leaves the settings files, the record and the given-back note exactly as main's, and the editor
part of `saw harden --take-back` puts back the same settings and keeps the same record."""
import json
import os
import shutil
import sys
import unittest
from pathlib import Path

from stayawake.bots.security.harden import settings as editorsettings
from tests.support.harden_homes import HardenHomeCase, stopped_or, tree_of

PLACED = """{
  "task.allowAutomaticTasks": "off",
  "chat.tools.terminal.autoApprove": {"rm": false, "curl": {"approve": false}},
  "security.workspace.trust.startupPrompt": "always"
}
"""


def change(path, key, at, was):
    return {"path": str(path), "key": key, "at": at, "was": was}


def nested_record(settings, depth):
    """Write a record whose first entry is a list nested `depth` deep, beside one change to put back."""
    entry = json.dumps(change(settings, "task.allowAutomaticTasks", ["task.allowAutomaticTasks"], '"on"'))
    return '{"version": 1, "entries": [' + "[" * depth + "]" * depth + ", " + entry + "]}"


DEEP = ("nested 990 deep", "nested 3000 deep")


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class TakingTheEditorControlsBackMatchesMain(HardenHomeCase):

    def placed(self, mode=0o644):
        return self.editor("Code", PLACED, mode)

    def records(self):
        """Each record a take-back may meet, by name."""
        settings = self.placed()
        return {
            "every kind of change": {"version": 1, "entries": [
                change(settings, "task.allowAutomaticTasks", ["task.allowAutomaticTasks"], '"on"'),
                change(settings, "chat.tools.terminal.autoApprove.rm", ["chat.tools.terminal.autoApprove", "rm"], "true"),
                change(settings, "curl.approve", ["chat.tools.terminal.autoApprove", "curl", "approve"], "true"),
                change(settings, "security.workspace.trust.startupPrompt", ["security.workspace.trust.startupPrompt"], None)]},
            "only restored": {"version": 1, "entries": [change(settings, "task.allowAutomaticTasks", None, '"on"')]},
            "none": {"version": 1, "entries": []},
            "already back": {"version": 1, "entries": [change(settings, "task.allowAutomaticTasks", ["task.allowAutomaticTasks"], '"off"')]},
            "file gone": {"version": 1, "entries": [change(self.home / "gone.json", "a", ["a"], "1")]},
            "odd entries": {"version": 1, "entries": [
                "text", {"path": 5, "key": "k", "was": "1"}, change(settings, "n", [7], 5), change(settings, "x", ["x"], [1, {"a": None}]),
                change(settings, "deep", ["a", "b", "c", "d"], "1"), change(settings, "", [], "true"),
                change(settings, "big", ["big"], None) | {"extra": [10 ** 30, 1e-7, "é"]}]},
            "a literal where one is": {"version": 1, "entries": [change(settings, "task.allowAutomaticTasks", ["task.allowAutomaticTasks"], 5)]},
            "a member where one is": {"version": 1, "entries": [change(settings, "rm", ["chat.tools.terminal.autoApprove", "rm"], True)]},
            "entries not a list": {"version": 1, "entries": {"a": 1}},
            "a list": [1],
            "not json": "{nope",
            "byte order mark": '﻿{"version": 1, "entries": []}',
            "not utf-8": b'{"version": 1, "entries": ["\xff"]}',
            "nested 990 deep": nested_record(settings, 990),
            "nested 3000 deep": nested_record(settings, 3000),
        }

    def prepare(self, document) -> Path:
        for child in self.home.iterdir():
            shutil.rmtree(child) if child.is_dir() else child.unlink()
        shutil.rmtree(self.root / "prepared", ignore_errors=True)
        settings = self.placed()
        self.record(document)
        return settings

    def each_record(self, main_side, rust_side, main_stopped):
        """Compare both sides on each record. Where main stops on a deep record, as its Python's own
        limit decides, the Rust is held to what it does with the same record shallow."""
        for name, document in self.records().items():
            with self.subTest(name):
                settings = self.prepare(document)
                main, rust = self.both(main_side, rust_side)
                if name in DEEP and main_stopped(main[0]):
                    self.prepare(nested_record(settings, 1))
                    self.assertEqual(rust, (rust_side(), tree_of(self.home)))
                else:
                    self.assertEqual(rust[0], main[0])
                    self.assertEqual(rust[1], main[1])

    def main_take_back(self):
        def main():
            back = editorsettings.take_back()
            return {"restored": [json.dumps(label) for label in back.restored], "kept": [json.dumps(label) for label in back.kept],
                    "failed": [json.dumps(label) for label in back.failed],
                    "unreadable_record": back.unreadable_record, "record_not_updated": back.record_not_updated,
                    "done": back.done}
        return stopped_or(self.in_main(main))

    def rust_take_back(self):
        return stopped_or(self.probe({"ask": "take_back", "env": self.environment}))

    def take_back(self):
        self.assert_same(self.main_take_back, self.rust_take_back)

    def test_a_record_naming_a_path_that_is_not_utf_8(self):
        settings = self.placed()
        odd = settings.with_name(os.fsdecode(b"caf\xff.json"))
        odd.write_bytes(settings.read_bytes())
        unnamable = settings.with_name("caf\ud800.json")
        key = "task.allowAutomaticTasks"
        self.record({"version": 1, "entries": [change(odd, key, [key], '"on"'), change(unnamable, key, [key], '"on"'),
                                               change(odd, "security.workspace.trust.startupPrompt", None, None)]})
        self.take_back()

    def test_a_record_deeper_than_main_reads_is_put_back_as_a_shallow_one(self):
        """A record nested past main's own stack is put back exactly like the same record shallow."""
        done = []
        for depth in (1, 100000):
            for child in self.home.iterdir():
                shutil.rmtree(child) if child.is_dir() else child.unlink()
            self.record(nested_record(self.placed(), depth))
            done.append((self.probe({"ask": "take_back", "env": self.environment}), tree_of(self.home)))
        self.assertEqual(done[1], done[0])
        self.assertEqual(len(done[0][0]["restored"]), 1)

    def test_the_editor_part_of_take_back_on_each_record(self):
        self.each_record(self.main_take_back, self.rust_take_back,
                         lambda main: bool(main.get("stopped") or main.get("unreadable_record")))

    def test_take_back_ide_on_each_record(self):
        argv = ["harden", "--take-back", "--ide"]
        self.each_record(lambda: self.command([sys.executable, "-m", "stayawake"], argv), lambda: self.command([str(self.saw)], argv),
                         lambda main: "could not be looked up" in main["stdout"] + main["stderr"])

    def test_take_back_ide_with_no_record_and_no_editor(self):
        self.assert_command_same(["harden", "--take-back", "--ide", "--no-stream"])

    def test_take_back_ide_keeps_the_mode_of_each_settings_file(self):
        settings = self.placed(0o640)
        self.record({"version": 1, "entries": [change(settings, "task.allowAutomaticTasks", ["task.allowAutomaticTasks"], '"on"')]})
        self.assert_command_same(["harden", "--take-back", "--ide"])

    def test_take_back_ide_when_the_note_cannot_be_written(self):
        self.placed()
        (self.home / ".local/state/saw/editor-controls-given-back").mkdir(parents=True)
        self.assert_command_same(["harden", "--take-back", "--ide"])

    def test_take_back_ide_when_the_record_is_a_folder(self):
        (self.home / ".local/state/saw/editor-changes.json").mkdir(parents=True)
        self.assert_command_same(["harden", "--take-back", "--ide"])

    def test_ide_without_take_back_is_refused(self):
        main = self.assert_command_same(["harden", "--ide"])
        self.assertEqual(main[0]["status"], 2)


if __name__ == "__main__":
    unittest.main()
