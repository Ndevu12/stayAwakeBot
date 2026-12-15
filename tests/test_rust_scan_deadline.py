"""The Rust `saw scan --deadline` stops the way main's does. A deadline far beyond the scan gives the report of no
deadline. A deadline reached while the targets are found names the paths asked. A target the deadline cuts short is
reported unfinished with no findings, a target finished in time keeps its result, and no process the run started is
left behind. Every deadline here leaves a wide margin on both sides. The infected samples are built at runtime."""
import json
import os
import shutil
import subprocess
import unittest

from stayawake.bots.security.service.run import DEADLINE_REASON
from tests.support import samples
from tests.support.gitrepo import GitSandbox
from tests.support.planner_trees import write
from tests.support.rust_probe import built_example
from tests.support.scan_report_sides import BothSides

_FILES_TO_OUTLAST_HALF_A_SECOND = 20_000
_FILES_TO_OUTLAST_EIGHT_SECONDS = 60_000
_FOLDERS_TO_OUTLAST_A_MILLISECOND = 20_000
_BEFORE_THE_TARGETS = "the scan reached its deadline before it found its targets"


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class TheDeadlineStopsTheScanAsMainStopsIt(BothSides, GitSandbox):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-cli", "scan_probe")

    def setUp(self):
        super().setUp()
        self.home = self.owned(self.root / "home")
        self.out = self.owned(self.root / "out")
        self.kept_home = self.home / ".local" / "state" / "saw" / "reports"

    def small_targets(self) -> list:
        """Make a clean folder, an infected project and an infected repository. Returns them."""
        repository = self.new_repo("infected-repo")
        samples.write_infected_project(repository / "app")
        self.commit(repository, "files")
        return [str(write(self.root / "targets" / "clean" / "index.js", "1;\n").parent),
                str(samples.write_infected_project(self.root / "targets" / "infected" / "app").parent),
                str(repository)]

    def wide_glob(self, folders: int) -> str:
        """Make a folder of empty folders. Takes how many. Returns a glob naming each of them."""
        wide = self.root / "targets" / "wide"
        for index in range(folders):
            (wide / f"d{index}").mkdir(parents=True)
        return str(wide / "*")

    def large_tree(self, files: int) -> str:
        """Make a folder of small files. Takes how many. Returns it."""
        tree = self.root / "targets" / "large"
        tree.mkdir(parents=True)
        for index in range(files):
            (tree / f"f{index}.js").write_text(f"module.exports = function f{index}(a) {{ return a + {index}; }};\n")
        return str(tree)

    def nothing_left_running(self, named: str) -> None:
        """Require that no process naming a path is left. Takes the path."""
        listed = subprocess.run(["pgrep", "-f", named], capture_output=True, text=True).stdout
        self.assertEqual(listed.split(), [])

    def test_a_deadline_far_beyond_the_scan_gives_the_report_of_no_deadline(self):
        targets = self.small_targets()
        for shown in (["--json"], ["-d", "reports"]):
            with self.subTest(shown=shown):
                given = self.both(*targets, *shown, "--deadline", "3600", any_order=True)
                unbounded = self.both(*targets, *shown, any_order=True)
                self.assertEqual(given, unbounded)
                self.assertEqual(given["status"], 1)

    def test_a_deadline_reached_while_the_targets_are_found_names_the_paths_asked(self):
        targets = [self.wide_glob(_FOLDERS_TO_OUTLAST_A_MILLISECOND), *self.small_targets()]
        for shown in (["--json"], ["-d", "reports"]):
            with self.subTest(shown=shown):
                scanned = self.both(*targets, *shown, "--deadline", "0.001")
                self.assertEqual(scanned["status"], 2)
        report = json.loads(self.both(*targets, "--json", "--deadline", "0.001")["stdout"])
        self.assertEqual([(result["target"], result["error"]) for result in report["results"]],
                         [(", ".join(targets), _BEFORE_THE_TARGETS)])

    def test_a_target_the_deadline_cuts_short_is_reported_unfinished_with_no_findings(self):
        tree = self.large_tree(_FILES_TO_OUTLAST_HALF_A_SECOND)
        for shown in (["--json"], ["-d", "reports"]):
            with self.subTest(shown=shown):
                scanned = self.both(tree, *shown, "--deadline", "0.5")
                self.assertEqual(scanned["status"], 2)
                self.nothing_left_running(tree)
        report = json.loads(self.both(tree, "--json", "--deadline", "0.5")["stdout"])
        self.assertEqual([(result["error"], result["findings"]) for result in report["results"]], [(DEADLINE_REASON, [])])

    def test_targets_finished_before_the_deadline_keep_their_results(self):
        targets = [*self.small_targets()[:2], self.large_tree(_FILES_TO_OUTLAST_EIGHT_SECONDS)]
        for workers in (["-j", "1"], ["-j", "3"]):
            with self.subTest(workers=workers):
                scanned = self.both(*targets, *workers, "--json", "--deadline", "8", any_order=True)
                self.nothing_left_running(targets[-1])
                results = json.loads(scanned["stdout"])["results"]
                self.assertEqual([result["error"] for result in results], [None, None, DEADLINE_REASON])
                self.assertTrue(results[1]["findings"])
                self.assertEqual(scanned["status"], 1)


if __name__ == "__main__":
    unittest.main()
