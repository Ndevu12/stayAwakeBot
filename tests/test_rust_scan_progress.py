"""The Rust `saw scan --progress jsonl` writes main's events. Heartbeats, whose count depends on the run's length, are
taken out of each side and checked apart, and targets on several workers may begin in any order."""
import json
import os
import shutil
import unittest

from stayawake.bots.security.service.run import DEADLINE_REASON
from tests.support import samples
from tests.support.gitrepo import GitSandbox
from tests.support.planner_trees import write
from tests.support.rust_probe import built_example
from tests.support.scan_report_sides import BothSides

# Main lists these files well within the deadline, and neither side scans their lines within it.
_FILES_LISTED_BEFORE_THE_DEADLINE = 2_000
_LINES_SCANNED_PAST_THE_DEADLINE = 80
_DEADLINE_SECONDS = "2"
_COMMITS = 3


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class TheProgressEventsAreMains(BothSides, GitSandbox):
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
        self.heartbeats = []

    def without_heartbeats(self, any_order: bool = False):
        """Make what takes each side's heartbeats out of its error stream, keeping them, and puts the targets it
        says begin in one order. Takes whether they may begin in any order. Returns it."""
        def rewritten(stderr: str) -> str:
            kept, starts = [], []
            for line in stderr.split("\n"):
                event = json.loads(line) if line.startswith("{") else {}
                if event.get("event") == "progress":
                    self.heartbeats.append(event)
                    continue
                if event.get("event") == "target":
                    starts.append(len(kept))
                kept.append(line)
            if any_order:
                for place, line in zip(starts, sorted(kept[place] for place in starts)):
                    kept[place] = line
            return "\n".join(kept)
        return rewritten

    def events(self, *argv: str, any_order: bool = False) -> tuple[dict, list[dict]]:
        """Run both sides with progress events and require the same output. Takes the arguments and whether targets
        may begin in any order. Returns main's run and its events, heartbeats left out."""
        scanned = self.both(*argv, "--progress", "jsonl", normalise=self.without_heartbeats(any_order),
                            any_order=any_order)
        return scanned, [json.loads(line) for line in scanned["stderr"].split("\n") if line.startswith("{")]

    def assert_heartbeats(self, target: str, phase: str, total: int, counted: bool) -> None:
        """Require every heartbeat either side wrote to say a phase. Takes its target, its phase, its total and
        whether it counts what is done."""
        for beat in self.heartbeats:
            done = beat.pop("done", None)
            self.assertEqual(beat, {"event": "progress", "target": target, "phase": phase, "total": total})
            self.assertEqual(done is not None, counted)
            if counted:
                self.assertTrue(0 <= done <= total, beat)

    def small_targets(self) -> list:
        """Make a clean folder, an infected project and an infected repository. Returns them."""
        repository = self.new_repo("infected-repo")
        samples.write_infected_project(repository / "app")
        self.commit(repository, "files")
        return [str(write(self.root / "targets" / "clean" / "index.js", "1;\n").parent),
                str(samples.write_infected_project(self.root / "targets" / "infected" / "app").parent),
                str(repository)]

    def slow_tree(self) -> str:
        """Make a folder of files that are quick to list and slow to scan. Returns it."""
        tree = self.root / "targets" / "slow"
        tree.mkdir(parents=True)
        body = "".join(f"module.exports.f{line} = function f{line}(a) {{ return a + {line}; }};\n"
                       for line in range(_LINES_SCANNED_PAST_THE_DEADLINE))
        for index in range(_FILES_LISTED_BEFORE_THE_DEADLINE):
            (tree / f"f{index}.js").write_text(f"// file {index}\n{body}")
        return str(tree)

    def test_a_folder_scanned_alone_says_its_target_and_its_work(self):
        folder = self.root / "targets" / "infected" / "app"
        samples.write_infected_project(folder)
        write(folder / "lib" / "util.js", "module.exports = 1;\n" * 40)
        for shown in (["--json"], []):
            with self.subTest(shown=shown):
                scanned, events = self.events(str(folder), *shown)
                self.assertEqual([event["event"] for event in events], ["start", "step", "target", "plan", "done"])
                self.assertEqual(events[2]["path"], str(folder))
                self.assertGreater(events[3]["bytes"], 0)
                self.assertEqual(events[3]["workers"], 1)
                self.assertEqual(events[-1], {"event": "done", "exit": scanned["status"]})
        self.assert_heartbeats(events[3]["target"], "files", events[3]["files"], False)

    def test_a_repository_scanned_alone_counts_the_commits_its_references_reach(self):
        repository = self.new_repo("counted")
        for round_number in range(_COMMITS):
            write(repository / f"file{round_number}.js", f"module.exports = {round_number};\n")
            self.commit(repository, f"round {round_number}")
        self.git(repository, "branch", "side")
        _, events = self.events(str(repository), "--json")
        self.assertEqual(events[3]["commits"], _COMMITS)

    def test_several_targets_say_each_as_it_begins(self):
        targets = self.small_targets()
        for workers in (["-j", "1"], []):
            with self.subTest(workers=workers):
                scanned, events = self.events(*targets, *workers, "--json", any_order=not workers)
                self.assertEqual([event["event"] for event in events], ["start", "step", "target", "target", "target", "done"])
                self.assertEqual(sorted(event["index"] for event in events[2:5]), [1, 2, 3])
                self.assertEqual(scanned["status"], 1)
        self.assert_heartbeats("", "targets", len(targets), True)

    def test_a_target_the_deadline_cuts_short_keeps_its_plan(self):
        tree = self.slow_tree()
        scanned, events = self.events(tree, "-j", "1", "--json", "--deadline", _DEADLINE_SECONDS)
        self.assertEqual([event["event"] for event in events], ["start", "step", "target", "plan", "done"])
        self.assertEqual(events[3]["files"], _FILES_LISTED_BEFORE_THE_DEADLINE)
        self.assertEqual([result["error"] for result in json.loads(scanned["stdout"])["results"]], [DEADLINE_REASON])
        self.assertEqual(events[-1], {"event": "done", "exit": 2})
        clean = str(write(self.root / "targets" / "clean" / "index.js", "1;\n").parent)
        scanned, events = self.events(clean, tree, "-j", "1", "--json", "--deadline", _DEADLINE_SECONDS)
        self.assertEqual([(event["event"], event.get("index")) for event in events],
                         [("start", None), ("step", None), ("target", 1), ("target", 2), ("done", None)])
        self.assertEqual([result["error"] for result in json.loads(scanned["stdout"])["results"]], [None, DEADLINE_REASON])

    def test_planning_that_finds_nothing_says_the_step_and_the_end(self):
        missing = str(self.root / "missing")
        scanned, events = self.events(missing, "--json")
        self.assertEqual([event["event"] for event in events], ["start", "step", "done"])
        self.assertEqual(events[1], {"event": "step", "id": "discovering-targets", "label": "Discovering targets"})
        self.assertEqual(scanned["status"], 2)


if __name__ == "__main__":
    unittest.main()
