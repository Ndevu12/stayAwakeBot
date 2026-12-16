"""saw-utils reads and changes one value in JSON-with-comments settings text exactly as main's settings
editor does: the literal at a key, a key set or added, and a member of a table set."""
import json
import os
import shutil
import subprocess
import unittest

from stayawake.bots.security.harden import jsonc
from tests.support.rust_probe import built_example

TEXTS = [
    "{}", "{ }", "{\n}", "{\n  // c\n}", '{"a": 1}', '{"a": 1,}', '{\n  "a": "x"\n}\n', '{\n\t"a": true\n}',
    '{"a": 1} // tail', '/* lead */ {"a": 1}', ' {"a": 1}', '{"a": 1}\n\n', "[]", "", "not json", '{"a": {"a": 1}}',
    '{"a": 1, "a": 2}', '{"a": "1", "b": -1.5e+3}', '{"a": null}', '{"a": [1]}', '{"a": {"b": true}}',
    '{\r\n  "a": 1\r\n}', '{\n/* é */ "b": 1\n}', '{\n　"b": 1\n}', '{\n  "s": "// not a comment",\n  "a": 1\n}',
    '{"x": "\\"a\\": 1"}', '{\n  "a" :\n  "y"\n}', '{"a": 1 /* c */}', '{"a": 0x1}', '{"a": ١}', '{"a": 012}',
    '{"t": {"rm": true, "ls": false, "rm": true}}', '{"t": {"rm": {"approve": true}}}', '{"t": {"x": "{"}, "rm": true}',
    '{"t": { "rm" : false }}', '{"t": [], "t": {"rm": true}}', '{"t": {"rm": true}', '{"t.rm": true}', '{"a.b": "c"}',
    '{\n    "first": 1,\n    // comment\n    "last": 2\n}', '{\n"x": 1}', '{\n  * star\n  "x": 1\n}', '{"é": 1}',
]
KEYS = ["a", "b", "t", "rm", "a.b", "missing", "", "é", "x"]
VALUES = ["false", '"off"', "1", "true"]


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class SettingsEditsMatchMain(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-cli", "harden_probe")

    def ask(self, requests):
        printed = subprocess.run([str(self.tool)], input="\n".join(json.dumps(r) for r in requests), capture_output=True,
                                 text=True, check=True).stdout.splitlines()
        self.assertEqual(len(printed), len(requests))
        return [json.loads(line) for line in printed]

    @staticmethod
    def edited(result):
        return None if result is None else [result[0], result[1].key, result[1].value, result[1].was]

    def test_the_literal_at_a_key(self):
        requests = [{"ask": "edit", "op": "value_at", "text": text, "key": key} for text in TEXTS for key in KEYS]
        self.assertEqual(self.ask(requests), [jsonc.value_at(r["text"], r["key"]) for r in requests])

    def test_setting_or_adding_a_key(self):
        requests = [{"ask": "edit", "op": "set_value", "text": text, "key": key, "value": value}
                    for text in TEXTS for key in KEYS for value in VALUES]
        expected = [self.edited(jsonc.set_value(r["text"], r["key"], r["value"])) for r in requests]
        self.assertEqual(self.ask(requests), expected)

    def test_setting_a_member_of_a_table(self):
        requests = [{"ask": "edit", "op": "set_member", "text": text, "key": key, "member": member, "value": value}
                    for text in TEXTS for key in ("t", "rm", "a") for member in ("rm", "approve", "ls")
                    for value in ("false", "true")]
        expected = [self.edited(jsonc.set_member(r["text"], r["key"], r["member"], r["value"])) for r in requests]
        self.assertEqual(self.ask(requests), expected)


if __name__ == "__main__":
    unittest.main()
