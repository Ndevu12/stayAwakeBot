#!/usr/bin/env python3
"""Every string the Rust build prints keeps the wording rules, not only the lines a change adds."""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / ".claude" / "skills" / "before-publishing" / "wording_check.py"
spec = importlib.util.spec_from_file_location("wording_check", CHECKER)
wording_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wording_check)

ABOUT_A_FILE_OR_GIT = "says what went wrong with a file, or what git said"
A_CONDITION_TO_ACT_ON = "says what this run left open, with what to do about it"
A_WAIT_THE_OPERATOR_SITS_THROUGH = "says how long the operator waits"
A_PLACEHOLDER_S_NAME = "only the placeholder's name matches"
ALLOWED = {
    "the threshold of {} is not a whole number": ABOUT_A_FILE_OR_GIT,
    "git could not read every object: {}": ABOUT_A_FILE_OR_GIT,
    "the file did not read back as written": ABOUT_A_FILE_OR_GIT,
    "Git does not read it, so it looks unused. Confirm you do not rely on HTTPS auth before removing it.":
        ABOUT_A_FILE_OR_GIT,
    "A running process was not examined that process": A_CONDITION_TO_ACT_ON,
    "{} running processes were not examined those processes": A_CONDITION_TO_ACT_ON,
    "saw: this folder's git settings start programs saw cannot check. git ran without them.": A_CONDITION_TO_ACT_ON,
    "saw: asked the editor; waiting up to {seconds} seconds for its answer.": A_WAIT_THE_OPERATOR_SITS_THROUGH,
    "{said}\\nRun `{command}` as typed anyway?{unchecked} [y/N]": A_PLACEHOLDER_S_NAME,
}


def rules_broken_in(sources: dict[str, str]) -> dict[str, str]:
    found = {}
    for path, source in sources.items():
        before = ""
        for line in source.splitlines():
            for rule, text in wording_check.rules_broken(path, line, before):
                found[text] = f"{path}: [{rule}] {text}"
            before = line
    return found


class TestEveryStringTheRustBuildPrints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        files = sorted(ROOT.glob("crates/*/src/**/*.rs"))
        cls.sources = {file.relative_to(ROOT).as_posix(): file.read_text(encoding="utf-8") for file in files}
        cls.found = rules_broken_in(cls.sources)

    def test_the_sources_are_read(self):
        self.assertGreater(len(self.sources), 500)
        self.assertIn("crates/saw-present/src/hook_messages.rs", self.sources)

    def test_no_string_breaks_a_wording_rule(self):
        self.assertEqual([], [shown for text, shown in sorted(self.found.items()) if text not in ALLOWED])

    def test_each_allowed_string_is_still_printed(self):
        self.assertEqual([], sorted(set(ALLOWED) - set(self.found)))


class TestTheRulesFindWhatTheyName(unittest.TestCase):
    def test_a_printed_string_that_breaks_a_rule_is_found_and_a_comment_is_not(self):
        path = "crates/saw-present/src/made_up.rs"
        printed = 'println!("This entry was graded by an exec surface match.");'
        self.assertEqual(1, len(rules_broken_in({path: printed})))
        self.assertEqual({}, rules_broken_in({path: "// This entry was graded by an exec surface match."}))


if __name__ == "__main__":
    unittest.main()
