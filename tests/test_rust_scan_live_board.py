"""The Rust `saw scan` leaves a terminal showing main's final screen once the live output closes, the frames before it
left out. Targets on several workers may finish in any order."""
import json
import os
import shutil
import sys
import unittest
from pathlib import Path

from tests.support import samples
from tests.support.gitrepo import GitSandbox
from tests.support.isolation import environment_for
from tests.support.live_output_runs import ANSWER_CHANGING
from tests.support.planner_trees import write
from tests.support.rust_probe import REPO_ROOT, built_example
from tests.support.scan_report_runs import CASE_VARIABLES, NOW
from tests.support.scan_report_sides import target_lines_in_any_order
from tests.support.terminal_capture import run_attached
from tests.support.terminal_screen import final_screen
from stayawake.utils.release import RELEASE

MAIN_DRIVER = Path(__file__).resolve().parent / "support" / "scan_live_main.py"
TERMINAL = {"TERM": "xterm-256color", "COLUMNS": "100"}


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class TheLiveBoardLeavesMainsScreen(GitSandbox):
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

    def environment(self) -> dict:
        """Build both sides' environment: the suite's, less what changes the answer, with the home and terminal."""
        dropped = set(CASE_VARIABLES) | set(ANSWER_CHANGING)
        kept = {name: value for name, value in os.environ.items() if name not in dropped}
        return {**kept, **environment_for(self.home), **TERMINAL, "TMPDIR": str(self.root),
                "PYTHONPATH": str(REPO_ROOT / "src")}

    def screens(self, *argv: str, any_order: bool = False) -> dict:
        """Run both sides with the error stream on a terminal and require the same screen, report and status. Takes
        the arguments and whether targets may finish in any order. Returns main's screen."""
        request = json.dumps({"argv": ["scan", *argv], "now": NOW, "release": RELEASE})
        sides = {}
        for side, command in (("main", [sys.executable, str(MAIN_DRIVER), *argv]), ("rust", [str(self.probe), request])):
            out, err, status = run_attached(command, self.environment(), stdout_terminal=False, stderr_terminal=True,
                                            cwd=self.folder)
            screen = "\n".join(final_screen(err))
            sides[side] = {"screen": target_lines_in_any_order(screen) if any_order else screen,
                           "stdout": out.decode("utf-8"), "status": status}
        self.assertEqual(sides["rust"], sides["main"])
        return sides["main"]

    def small_targets(self) -> list:
        """Make a clean folder, an infected project and an infected repository. Returns them."""
        repository = self.new_repo("infected-repo")
        samples.write_infected_project(repository / "app")
        self.commit(repository, "files")
        return [str(write(self.root / "targets" / "clean" / "index.js", "1;\n").parent),
                str(samples.write_infected_project(self.root / "targets" / "infected" / "app").parent),
                str(repository)]

    def test_several_targets_leave_a_coloured_line_each_once_the_board_closes(self):
        targets = self.small_targets()
        for workers in (["-j", "1"], []):
            with self.subTest(workers=workers):
                shown = self.screens(*targets, *workers, "--json", any_order=not workers)
                lines = shown["screen"].split("\n")
                self.assertEqual(lines[0], "Found 3 repositories to scan.")
                self.assertEqual(sum("\x1b[" in line and "] \x1b[" in line for line in lines), 3, shown["screen"])
                self.assertNotIn("Discovering", shown["screen"])
                self.assertNotIn("running ·", shown["screen"])
                self.assertEqual(shown["status"], 1)

    def test_a_sole_target_leaves_the_count_it_found(self):
        folder = write(self.root / "targets" / "clean" / "index.js", "1;\n").parent
        shown = self.screens(str(folder), "--json")
        self.assertEqual(shown["screen"], "Found 1 repository to scan.")
        self.assertEqual(shown["status"], 0)


if __name__ == "__main__":
    unittest.main()
