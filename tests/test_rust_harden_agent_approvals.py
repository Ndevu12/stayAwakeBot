"""The Rust withdraws and puts back the standing approvals of coding agents as main's `saw harden`
does: the same configurations written, the same record kept and the same outcome for each agent."""
import json
import os
import shutil
import unittest

from stayawake.bots.security.harden import approvals as agentapprovals
from tests.support.harden_homes import HardenHomeCase, stopped_or, tree_of

CLAUDE = ".claude/settings.json"
CLAUDE_LOCAL = ".claude/settings.local.json"
CURSOR = ".cursor/cli-config.json"
CODEX = ".codex/config.toml"
RECORD = ".local/state/saw/agent-approvals.json"

RISKY = """{
  "permissions": {
    "allow": [
      "Bash(npm install:*)",
      "Bash(git status)",
      "Read(*)",
      "Bash(curl:*)"
    ],
    "defaultMode": "bypassPermissions"
  }
}
"""
CONFIGURATIONS = {
    "risky": {CLAUDE: RISKY},
    "catch-all": {CLAUDE: '{"permissions": {"allow": ["Bash(*)", "*", "Bash(ls)"]}}'},
    "one rule only": {CLAUDE: '{"permissions": {"allow": ["Bash(rm -rf:*)"]}}'},
    "rule twice": {CLAUDE: '{"permissions": {"allow": ["Bash(rm:*)", "Bash(rm:*)"]}}'},
    "rule also elsewhere": {CLAUDE: '{"note": "Bash(rm:*)", "permissions": {"allow": ["Bash(rm:*)"]}}'},
    "rule also a value after the list": {CLAUDE: '{"permissions": {"allow": ["Bash(ls)", "Bash(rm:*)"]}, "note": "Bash(rm:*)", "y": 1}'},
    "rule in two lists": {CLAUDE: '{"a": {"allow": ["Bash(sudo:*)"]}, "b": {"allow": ["Bash(sudo:*)"]}}'},
    "not ascii": {CLAUDE: '{"permissions": {"allow": ["Bash(rm é:*)", "Bash(curl \\u00e9)"]}}'},
    "number in the list": {CLAUDE: '{"permissions": {"allow": [1, "Bash(wget:*)", true, null]}}'},
    "spaced": {CLAUDE: '{"permissions": {"allow" : [ "Bash(ssh:*)" ,\n\t"Bash(ls)" ] }}'},
    "crlf": {CLAUDE: '{\r\n  "permissions": {\r\n    "allow": [\r\n      "Bash(node:*)",\r\n      "Bash(ls)"\r\n    ]\r\n  }\r\n}\r\n'},
    "already safe": {CLAUDE: '{"permissions": {"allow": ["Bash(git status)", "Read(*)"], "defaultMode": "default"}}'},
    "not json": {CLAUDE: "{ nope"},
    "empty": {CLAUDE: ""},
    "not utf-8": {CLAUDE: b'{"permissions": {"allow": ["\xff"]}}'},
    "byte order mark": {CLAUDE: '﻿{"permissions": {"allow": ["Bash(rm:*)"]}}'},
    "too deep": {CLAUDE: "[" * 5000 + "]" * 5000},
    "local settings too": {CLAUDE: RISKY, CLAUDE_LOCAL: '{"permissions": {"allow": ["Bash(python3:*)"]}}'},
    "cursor asks nothing": {CURSOR: '{"approvalmode": "yolo", "permissions": {"allow": ["Shell(rm)", "Shell(ls)"]}}'},
    "cursor camel case": {CURSOR: '{"approvalMode": "auto", "permissions": {"allow": ["Shell(ls)"]}}'},
    "codex never": {CODEX: 'model = "o4"\napproval_policy = "never"\nsandbox_mode = "danger-full-access"\n'},
    "codex sandboxed": {CODEX: 'approval_policy = "never"\nsandbox_mode = "workspace-write"\n'},
    "codex unquoted": {CODEX: "approval_policy = never\n"},
    "codex twice": {CODEX: 'approval_policy = "never"\n[profile]\napproval_policy = "never"\n'},
    "codex with a comment": {CODEX: '# approval_policy = "never"\napproval_policy = "never" # mine\n'},
    "codex crlf": {CODEX: 'approval_policy = "never"\r\nsandbox = "off"\r\n'},
    "json key twice": {CLAUDE: '{"approval_policy": "never", "x": {"approval_policy": "never"}}'},
    "every agent": {CLAUDE: RISKY, CURSOR: '{"approvalmode": "off"}', CODEX: 'approval_mode = "full-auto"\nsandbox = "none"\n'},
}


def nested_record(entry, depth):
    """Write a record whose first entry is a list nested `depth` deep, beside one entry."""
    return '{"version": 1, "entries": [' + "[" * depth + "]" * depth + ", " + json.dumps(entry) + "]}"


def as_left(tree, written):
    """Mark the record when it is left byte for byte as written."""
    found = tree.get(RECORD)
    if found and found[0] == "file" and found[1] == written:
        return {**tree, RECORD: ["file", "left as written", found[2]]}
    return tree


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class WithdrawingAgentApprovalsMatchesMain(HardenHomeCase):

    def clear(self):
        for child in self.home.iterdir():
            shutil.rmtree(child) if child.is_dir() else child.unlink()
        shutil.rmtree(self.root / "prepared", ignore_errors=True)

    def agent_record(self, document):
        text = document if isinstance(document, (str, bytes)) else json.dumps(document)
        return self.write(RECORD, text, 0o600)

    @staticmethod
    def main_settle():
        done = agentapprovals.settle()
        return {"outcomes": [[o.name, json.dumps(str(o.path)), o.state, o.detail] for o in done.outcomes],
                "settled": done.settled, "changed": done.changed}

    @staticmethod
    def main_take_back():
        back = agentapprovals.take_back()
        return {"restored": [json.dumps(path) for path in back.restored],
                "failed": [json.dumps(path) for path in back.failed], "unreadable_record": back.unreadable_record,
                "record_not_updated": back.record_not_updated, "done": back.done}

    def main_side(self, *passes):
        return [stopped_or(self.in_main(each)) for each in passes]

    def rust_side(self, *asks):
        """Run the probe with the environment given as bytes, a home that is not UTF-8 included."""
        as_bytes = {name: os.fsencode(value).hex() for name, value in self.environment.items()}
        return [stopped_or(self.probe({"ask": ask, "env_bytes": as_bytes})) for ask in asks]

    def settle(self):
        return self.assert_same(lambda: self.main_side(self.main_settle), lambda: self.rust_side("agents_settle"))

    def compare_deep(self, prepare, deep, shallow, main_pass, ask):
        """Compare both sides on a deep record. Where main stops on it, as its Python's own limit
        decides, the Rust is held to what it does with the same record shallow."""
        prepare(deep)
        main, rust = self.both(lambda: self.main_side(main_pass), lambda: self.rust_side(ask))
        if main[0][0].get("stopped") or main[0][0].get("unreadable_record"):
            prepare(shallow)
            self.assertEqual((rust[0], as_left(rust[1], deep)), (self.rust_side(ask), as_left(tree_of(self.home), shallow)))
        else:
            self.assertEqual(rust[0], main[0])
            self.assertEqual(rust[1], main[1])

    def test_each_kind_of_configuration(self):
        for name, files in CONFIGURATIONS.items():
            with self.subTest(name):
                self.clear()
                for relative, content in files.items():
                    self.write(relative, content)
                self.settle()

    def test_the_mode_of_a_configuration_is_kept(self):
        self.write(CLAUDE, RISKY, 0o640)
        main = self.settle()
        self.assertTrue(main[0][0]["changed"])

    def test_a_configuration_behind_a_link_is_not_written(self):
        target = self.write("dotfiles/settings.json", RISKY)
        (self.home / ".claude").mkdir()
        (self.home / CLAUDE).symlink_to(target)
        main = self.settle()
        self.assertFalse(main[0][0]["settled"])

    def test_a_record_already_holding_entries_keeps_them(self):
        self.write(CLAUDE, RISKY)
        self.agent_record({"version": 1, "entries": [{"path": "/x", "kind": "json", "rules": ["a"], "keys": {}}, 5,
                                                     {"path": "/y", "keys": {"k": 1.5e300}, "extra": [1, 2.0, True]}]})
        self.settle()

    def test_the_same_entry_is_not_recorded_twice(self):
        settings = self.write(CLAUDE, RISKY)
        rules = ["Bash(npm install:*)", "Bash(curl:*)"]
        self.agent_record({"version": 1, "entries": [{"path": str(settings), "kind": "json", "rules": rules,
                                                      "keys": {}}]})
        self.settle()

    def test_an_unreadable_record_leaves_the_change_unrecorded(self):
        def prepare(document):
            self.clear()
            self.write(CLAUDE, RISKY)
            self.agent_record(document)

        for document in ("{not json", '{"entries": 5}', "[]", b"\xff"):
            with self.subTest(document[:12]):
                prepare(document)
                self.settle()
        for depth in (990, 3000):
            with self.subTest(nested=depth):
                self.compare_deep(prepare, "[" * depth + "]" * depth, "[[]]", self.main_settle, "agents_settle")

    def test_a_record_deeper_than_main_reads_takes_the_change_as_a_shallow_one(self):
        """A record nested past main's own stack takes the change exactly like the same record shallow."""
        done = []
        for depth in (1, 100000):
            self.clear()
            self.write(CLAUDE, RISKY)
            other = {"path": str(self.home / "other.json"), "kind": "json", "rules": ["a"], "keys": {}}
            self.agent_record(nested_record(other, depth))
            done.append((self.rust_side("agents_settle"), tree_of(self.home)))
        self.assertEqual(done[1], done[0])
        self.assertTrue(done[0][0][0]["changed"])

    def test_a_home_that_is_not_utf_8(self):
        home = self.home / os.fsdecode(b"caf\xff")
        self.environment["HOME"] = str(home)
        self.write(f"{home.name}/{CLAUDE}", RISKY)
        self.write(f"{home.name}/{CODEX}", 'approval_policy = "never"\n')
        self.assert_same(lambda: self.main_side(self.main_settle, self.main_take_back),
                         lambda: self.rust_side("agents_settle", "agents_take_back"))

    def test_a_record_naming_a_path_that_is_not_utf_8(self):
        settings = self.write(os.fsdecode(b"caf\xff.json"), '{"permissions": {"allow": ["Bash(ls)"]}}')
        unnamable = str(self.home / "caf\ud800.json")
        self.agent_record({"version": 1, "entries": [{"path": str(settings), "kind": "json", "rules": ["Bash(rm:*)"], "keys": {}},
                                                     {"path": unnamable, "kind": "json", "rules": ["Bash(rm:*)"], "keys": {}}]})
        self.assert_same(lambda: self.main_side(self.main_take_back), lambda: self.rust_side("agents_take_back"))

    def test_a_record_that_is_a_folder(self):
        self.write(CLAUDE, RISKY)
        (self.home / RECORD).mkdir(parents=True)
        self.settle()


WITHDRAWN = """{
  "permissions": {
    "allow": [
      "Bash(git status)"
    ],
    "defaultMode": "default"
  },
  "approval_policy": "on-request"
}
"""


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class PuttingAgentApprovalsBackMatchesMain(WithdrawingAgentApprovalsMatchesMain):

    def entry(self, **fields):
        return {"path": str(self.home / CLAUDE), "kind": "json", "rules": ["Bash(rm:*)"], "keys": {}} | fields

    def records(self):
        """Each record a take-back may meet, by name."""
        return {
            "rules and keys": {"version": 1, "entries": [self.entry(rules=["Bash(rm:*)", "Bash(curl \u00e9)"],
                                                                   keys={"approval_policy": "never"})]},
            "a key with no earlier value": {"version": 1, "entries": [self.entry(rules=[], keys={"approval_policy": None})]},
            "a key holding a number": {"version": 1, "entries": [self.entry(rules=[], keys={"approval_policy": 5})]},
            "a key holding a list": {"version": 1, "entries": [self.entry(rules=[], keys={"approval_policy": [1, {"a": None}]})]},
            "a key not there": {"version": 1, "entries": [self.entry(rules=[], keys={"missing": "x"})]},
            "a key holding a lone surrogate": {"version": 1, "entries": [self.entry(keys={"approval_policy\udcff": "never"})]},
            "a null key holding a lone surrogate": {"version": 1, "entries": [self.entry(keys={"\ud800": None})]},
            "keys not a mapping": {"version": 1, "entries": [self.entry(keys=["approval_policy"])]},
            "rules as text": {"version": 1, "entries": [self.entry(rules="ab")]},
            "rules as a mapping": {"version": 1, "entries": [self.entry(rules={"Bash(sh:*)": 1})]},
            "rules not text": {"version": 1, "entries": [self.entry(rules=[1, None, "Bash(dd:*)"])]},
            "rules missing": {"version": 1, "entries": [{"path": str(self.home / CLAUDE)}]},
            "rules null": {"version": 1, "entries": [self.entry(rules=None)]},
            "rules a number": {"version": 1, "entries": [self.entry(rules=7)]},
            "path not text": {"version": 1, "entries": [self.entry(path=5), self.entry()]},
            "path empty": {"version": 1, "entries": [self.entry(path="")]},
            "file gone": {"version": 1, "entries": [self.entry(path=str(self.home / "gone.json"))]},
            "no allow list": {"version": 1, "entries": [self.entry(path=str(self.home / CODEX))]},
            "two entries, one fails": {"version": 1, "entries": [self.entry(path=str(self.home / "gone")), self.entry()]},
            "none": {"version": 1, "entries": []},
            "entries not a list": {"version": 1, "entries": {"a": 1}},
            "a list": [1],
            "not json": "{nope",
            "byte order mark": '\ufeff{"version": 1, "entries": []}',
            "not utf-8": b'{"version": 1, "entries": ["\xff"]}',
            "nested 990 deep": nested_record(self.entry(), 990),
            "nested 3000 deep": nested_record(self.entry(), 3000),
        }

    def take_back(self):
        return self.assert_same(lambda: self.main_side(self.main_take_back), lambda: self.rust_side("agents_take_back"))

    def test_take_back_on_each_record(self):
        def prepare(document):
            self.clear()
            self.write(CLAUDE, WITHDRAWN, 0o640)
            self.write(CODEX, 'approval_policy = "on-request"\n')
            self.agent_record(document)

        for name, document in self.records().items():
            with self.subTest(name):
                if name in ("nested 990 deep", "nested 3000 deep"):
                    self.compare_deep(prepare, document, nested_record(self.entry(), 1), self.main_take_back, "agents_take_back")
                    continue
                prepare(document)
                self.take_back()

    def test_a_record_deeper_than_main_reads_is_put_back_as_a_shallow_one(self):
        """A record nested past main's own stack is put back exactly like the same record shallow."""
        done = []
        for depth in (1, 100000):
            self.clear()
            self.write(CLAUDE, WITHDRAWN)
            self.agent_record(nested_record(self.entry(), depth))
            done.append((self.rust_side("agents_take_back"), tree_of(self.home)))
        self.assertEqual(done[1], done[0])
        self.assertEqual(len(done[0][0][0]["restored"]), 1)

    def test_take_back_with_no_record(self):
        self.write(CLAUDE, WITHDRAWN)
        self.take_back()

    def test_take_back_when_the_record_is_a_folder(self):
        (self.home / RECORD).mkdir(parents=True)
        self.take_back()

    def test_withdrawing_then_putting_back(self):
        for name, files in CONFIGURATIONS.items():
            with self.subTest(name):
                self.clear()
                for relative, content in files.items():
                    self.write(relative, content)
                self.assert_same(lambda: self.main_side(self.main_settle, self.main_take_back),
                                 lambda: self.rust_side("agents_settle", "agents_take_back"))

if __name__ == "__main__":
    unittest.main()
