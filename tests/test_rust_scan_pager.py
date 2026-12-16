"""The Rust `saw scan --pager` hands the pager main hands it the same report, command and environment, and leaves the
terminal as main leaves it: a report taller than the screen goes to the pager on a terminal, never with --json, without
a terminal or when it fits the screen, and a pager that cannot run leaves the report to saw. Each pager here is a
script that records what it was handed."""
import json
import os
import shlex
import shutil
import sys
import unittest
from pathlib import Path

from tests.support import samples
from tests.support.gitrepo import GitSandbox
from tests.support.isolation import environment_for
from tests.support.live_output_runs import ANSWER_CHANGING
from tests.support.rust_probe import REPO_ROOT, built_example
from tests.support.scan_report_runs import CASE_VARIABLES, NOW, entries, reset
from tests.support.terminal_capture import run_attached
from tests.support.terminal_screen import final_screen
from stayawake.utils.release import RELEASE

MAIN_DRIVER = Path(__file__).resolve().parent / "support" / "scan_live_main.py"
SYSTEM_FOLDERS = "/usr/bin:/bin"
RECORDER = """#!/bin/sh
{
printf 'argv:'
for word in "$0" "$@"
do
printf ' [%s]' "$word"
done
printf '\\n'
printf 'TERM=%s\\n' "${TERM-unset}"
printf 'LINES=%s\\n' "${LINES-unset}"
printf 'COLUMNS=%s\\n' "${COLUMNS-unset}"
printf 'PATH=%s\\n' "${PATH-unset}"
printf 'PYTHONPATH=%s\\n' "${PYTHONPATH-unset}"
printf 'PAGER=%s\\n' "${PAGER-unset}"
printf 'LESS=%s\\n' "${LESS-unset}"
printf 'stdin:\\n'
cat
} > "$PAGER_RECORD"
"""


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class ThePagerIsHandedWhatMainHandsIt(GitSandbox):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-cli", "scan_probe")

    def setUp(self):
        super().setUp()
        self.home = self.owned(self.root / "home")
        self.home.mkdir()
        self.folder = self.owned(self.root / "runs-in")
        self.folder.mkdir()
        self.record = self.root / "record"
        self.recorder = self.root / "pagers" / "recorder"
        self.recorder.parent.mkdir()
        self.recorder.write_text(RECORDER, encoding="utf-8")
        self.recorder.chmod(0o755)
        self.fake_less = self.root / "fake-bin" / "less"
        self.fake_less.parent.mkdir()
        shutil.copy(self.recorder, self.fake_less)
        self.fake_less.chmod(0o755)
        self.target = str(samples.write_infected_project(self.root / "targets" / "infected" / "app").parent)

    def environment(self, extra: dict) -> dict:
        """Build both sides' environment: the suite's, less what changes the answer, with the home, a terminal of
        known size, absolute PATH folders and the case's variables. A case's None unsets that variable."""
        dropped = set(CASE_VARIABLES) | set(ANSWER_CHANGING) | {"PAGER", "LINES", "LESS"}
        kept = {name: value for name, value in os.environ.items() if name not in dropped}
        variables = {**kept, **environment_for(self.home), "TERM": "xterm-256color", "COLUMNS": "100", "LINES": "5",
                     "PATH": SYSTEM_FOLDERS, "TMPDIR": str(self.root), "PYTHONPATH": str(REPO_ROOT / "src"),
                     "PAGER_RECORD": str(self.record), "PAGER": str(self.recorder), **extra}
        return {name: value for name, value in variables.items() if value is not None}

    def sides(self, *argv: str, terminal: bool = True, error_terminal: bool = False, extra: dict = None,
              reports: Path = None) -> dict:
        """Run both sides with each output stream on a terminal or a pipe, and require the same streams, status, report
        files and record of what the pager was handed, main's Markdown relabelled to the toolkit's icon. Takes the
        arguments, which streams are terminals, the case's variables and the folder `-d` names. Returns main's run,
        the final screen standing for an error stream on a terminal."""
        from tests.test_rust_scan_output_files import _labelled
        request = json.dumps({"argv": ["scan", *argv], "now": NOW, "release": RELEASE})
        found = {}
        commands = (("main", [sys.executable, str(MAIN_DRIVER), *argv]), ("rust", [str(self.probe), request]))
        for side, command in commands:
            if self.record.exists():
                self.record.unlink()
            if reports:
                reset(reports)
            out, err, status = run_attached(command, self.environment(extra or {}), stdout_terminal=terminal,
                                            stderr_terminal=error_terminal, cwd=self.folder)
            record = self.record.read_bytes().decode("utf-8") if self.record.exists() else None
            shown_error = "\n".join(final_screen(err)) if error_terminal else err.decode("utf-8")
            files = entries(reports) if reports else None
            if side == "main" and files:
                files = {name: [entry[0], _labelled(entry[1])] if name.endswith(".md") else entry
                         for name, entry in files.items()}
            found[side] = {"stdout": out.decode("utf-8"), "stderr": shown_error, "status": status, "record": record,
                           "files": files}
        self.assertEqual(found["rust"], found["main"])
        return found["main"]

    def assert_paged(self, shown: dict, argv: str) -> None:
        """Require a run that handed the whole report to a pager that took it. Takes the run and the pager's words."""
        self.assertEqual(shown["stdout"], "")
        self.assertEqual(shown["status"], 1)
        head, report = shown["record"].split("stdin:\n", 1)
        self.assertTrue(head.startswith(f"argv: {argv}\n"), head)
        self.assertIn("worm", report.lower())
        self.assertGreater(report.count("\n"), 5)

    def test_a_terminal_report_taller_than_the_screen_goes_to_the_pager(self):
        shown = self.sides(self.target, "--pager")
        self.assert_paged(shown, f"[{self.recorder}]")

    def test_a_pager_with_arguments_runs_through_the_shell_with_them(self):
        command = shlex.join([str(self.recorder), "--first", "two words", "$HOME"])
        shown = self.sides(self.target, "--pager", extra={"PAGER": f"  {command}  "})
        self.assert_paged(shown, f"[{self.recorder}] [--first] [two words] [$HOME]")

    def test_with_pager_named_by_no_one_saw_starts_less_showing_colour(self):
        less_first = {"PAGER": None, "PATH": f"{self.fake_less.parent}:{SYSTEM_FOLDERS}"}
        shown = self.sides(self.target, "--pager", extra=less_first)
        self.assert_paged(shown, f"[{self.fake_less}] [-R]")
        self.assertIn("\x1b[", shown["record"])

    def test_a_pager_that_cannot_run_leaves_the_report_to_saw(self):
        shown = self.sides(self.target, "--pager", extra={"PAGER": str(self.root / "no-such-pager")})
        self.assertIsNone(shown["record"])
        self.assertIn("worm", shown["stdout"].lower())
        self.assertIn("no-such-pager", shown["stderr"])

    def test_a_pager_command_that_does_not_split_leaves_the_report_to_saw(self):
        shown = self.sides(self.target, "--pager", extra={"PAGER": f"{self.recorder} 'unclosed"})
        self.assertIsNone(shown["record"])
        self.assertIn("worm", shown["stdout"].lower())

    def test_no_pager_runs_without_a_terminal_with_json_or_for_a_report_that_fits(self):
        for name, argv, terminal, extra in (("no terminal", ["--pager"], False, {}),
                                            ("json", ["--pager", "--json"], True, {}),
                                            ("fits the screen", ["--pager"], True, {"LINES": "1000"}),
                                            ("no --pager", [], True, {}),
                                            ("--no-stream", ["--pager", "--no-stream"], True, {})):
            with self.subTest(name):
                shown = self.sides(self.target, *argv, terminal=terminal, extra=extra)
                self.assertIsNone(shown["record"])
                self.assertNotEqual(shown["stdout"], "")
                self.assertEqual(shown["status"], 1)

    def test_a_paged_report_still_writes_the_report_files_and_points_at_them(self):
        reports = self.root / "reports"
        shown = self.sides(self.target, "--pager", "-d", str(reports), reports=reports)
        self.assert_paged(shown, f"[{self.recorder}]")
        self.assertIn("latest.md", shown["files"])
        self.assertIn(str(reports), shown["stderr"])

    def test_the_live_board_closes_on_the_error_terminal_while_the_report_is_paged(self):
        shown = self.sides(self.target, "--pager", error_terminal=True)
        self.assert_paged(shown, f"[{self.recorder}]")
        self.assertEqual(shown["stderr"].split("\n")[0], "Found 1 repository to scan.")


if __name__ == "__main__":
    unittest.main()
