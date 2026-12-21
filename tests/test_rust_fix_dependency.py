"""`saw fix` on a project that declares and installs a package the advisory database marks malicious:
main and the Rust are given the same repository and database and must say, leave and report the same.
Each side's list of removed lockfiles is compared sorted: main lists them in no set order."""
import json
import os
import shutil
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from tests.support.dependency_audit_cases import built_database
from tests.support.parity.cases import normalised_answer
from tests.support.parity.rows import Run, Step
from tests.support.parity.sandbox import Sandbox
from tests.support.parity.sides import SIDES, run_side

PACKAGE = {"name": "app", "version": "1.0.0", "dependencies": {"evil": "1.0.0", "clean": "1.0.0"}}
LOCK = {"name": "app", "version": "1.0.0", "lockfileVersion": 3, "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"evil": "1.0.0", "clean": "1.0.0"}},
    "node_modules/evil": {"version": "1.0.0"}, "node_modules/clean": {"version": "1.0.0"}}}
FOLDER = {"repository": [
    {"in": "origin", "commit": {"README.md": "hello\n", "package.json": json.dumps(PACKAGE, indent=2) + "\n",
                                "package-lock.json": json.dumps(LOCK, indent=2) + "\n", ".gitignore": "node_modules/\n"}},
    {"clone": True},
]}
INSTALLED = {"node_modules/evil/package.json": {"name": "evil", "version": "1.0.0"},
             "node_modules/clean/package.json": {"name": "clean", "version": "1.0.0"}}
COMPARED = ("output", "stderr", "exit", "folder", "origin")
SET_ASIDE = ("object_ids", "commit_dates", "pattern:Security fix — \\S+", "pattern:[0-9a-f]{32}")
TAKE_OUT = '{"id": "{question_id}", "action": "take-out"}\n'
KEEP = '{"id": "{question_id}", "action": "keep"}\n'
NOT_AN_ANSWER = '{"id": "{question_id}", "action": "remove"}\n'
ASKED = ("fix", "--ask=jsonl", ".")


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class FixDependencyMatchesMain(unittest.TestCase):
    """A malicious package a project declares and installs, fixed by main and by the Rust."""

    maxDiff = None

    def answer(self, base: Path, side: str, argv: tuple, stdin: str | None, tty: bool = False, env: dict | None = None) -> dict:
        sandbox = Sandbox.built(base / side, {}, FOLDER)
        built_database(sandbox.home / ".cache" / "saw" / "advisories", datetime.now().astimezone().isoformat())
        for path, body in INSTALLED.items():
            (sandbox.folder / path).parent.mkdir(parents=True, exist_ok=True)
            (sandbox.folder / path).write_text(json.dumps(body))
        step = Step(Run(argv, stdin, env or {}, "{folder}", tty), COMPARED, SET_ASIDE)
        answer = normalised_answer(sandbox, run_side(sandbox, side, step.run), step)
        if isinstance(answer["output"], dict):
            for result in answer["output"]["results"]:
                result["removed"] = sorted(result["removed"])
        return answer

    def compared(self, argv: tuple, stdin: str | None = None, tty: bool = False, env: dict | None = None) -> dict:
        with tempfile.TemporaryDirectory() as base:
            answers = {side: self.answer(Path(base), side, argv, stdin, tty, env) for side in SIDES}
        self.assertEqual(answers["main"], answers["rust"])
        return answers["main"]

    def test_a_malicious_package_is_kept_and_named_as_main_names_it(self):
        main = self.compared(("fix", "."))
        self.assertIn("evil", main["stderr"])

    def test_the_document_names_the_package_kept_as_main_does(self):
        main = self.compared(("fix", "--json", "."))
        self.assertIn("evil", json.dumps(main["output"]))


    def test_a_package_the_answer_takes_out_is_removed_from_the_manifest(self):
        main = self.compared(ASKED, TAKE_OUT)
        self.assertIn('"kind": "package"', main["stderr"])

    def test_a_package_the_answer_keeps_is_left_in_the_manifest(self):
        self.compared(ASKED, KEEP)

    def test_an_action_a_package_question_does_not_offer_is_asked_again_then_given_up(self):
        main = self.compared(ASKED, NOT_AN_ANSWER * 3)
        self.assertEqual(main["stderr"].count('"kind": "package"'), 3)

    def test_answers_that_end_before_the_package_question_keep_it(self):
        self.compared(ASKED, "")

    def test_the_package_choice_is_in_the_document_json_prints(self):
        main = self.compared(("fix", "--ask=jsonl", "--json", "."), TAKE_OUT)
        self.assertIn("take-out", json.dumps(main["output"]))


    def test_a_terminal_shows_the_package_and_removes_it_on_yes(self):
        main = self.compared(("fix", "."), "maybe\nyes\n", tty=True)
        self.assertIn("'maybe' is not an answer here", main["stderr"])

    def test_a_terminal_keeps_the_package_on_enter(self):
        main = self.compared(("fix", "."), "\n", tty=True)
        self.assertIn("a known-malicious package your project declares", main["stderr"])

    def test_a_terminal_in_ci_asks_nothing_names_no_paths_and_spins_over_each_step(self):
        main = self.compared(("fix", "."), "", tty=True, env={"CI": "true"})
        self.assertNotIn("a known-malicious package your project declares", main["stderr"])
        self.assertIn("still in it\r\n", main["stderr"])
        self.assertIn("\r\x1b[K\r\x1b[K", main["stderr"])


if __name__ == "__main__":
    unittest.main()
