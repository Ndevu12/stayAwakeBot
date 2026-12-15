"""The Rust `saw scan` scans several local targets at once the way main does. With one worker, with several, with
the machine's count and with the config's, standard output, standard error and the report files match main's, and
the line each target prints once finished may come in another order. A warning the advisory database gives while a
target is scanned comes once, after every target finishes. The infected samples are built at runtime."""
import json
import os
import shutil
import unittest

from tests.support import samples
from tests.support.gitrepo import GitSandbox
from tests.support.planner_trees import write
from tests.support.rust_probe import built_example
from tests.support.scan_report_sides import BothSides

_OLDER_FORMAT = "advisory cache is an older format"


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class SeveralTargetsAreScannedAtOnceAsMainScansThem(BothSides, GitSandbox):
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
        database = write(self.root / "advisories" / "manifest.json", json.dumps({"schema": 1})).parent
        self.older_database = {"SAW_ADVISORY_CACHE_DIR": str(database)}
        self.targets = [str(target) for target in self.fleet()]

    def fleet(self) -> list:
        """Make eight targets of every shape: clean folders, an infected project, an infected repository, a clean
        repository, a project with a lockfile, an infected file and a folder with nothing to read. Returns them."""
        infected_repository = self.new_repo("infected-repo")
        samples.write_infected_project(infected_repository / "app")
        self.commit(infected_repository, "files")
        clean_repository = self.new_repo("clean-repo")
        self.write(clean_repository, "index.js", "console.log('hello');\n")
        self.commit(clean_repository, "files")
        lock = {"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/left-pad": {"version": "1.3.0"}}}
        locked = write(self.root / "targets" / "locked" / "package-lock.json", json.dumps(lock)).parent
        write(locked / "package.json", json.dumps({"dependencies": {"left-pad": "1.3.0"}}))
        empty = self.root / "targets" / "empty"
        (empty / "inside").mkdir(parents=True)
        return [write(self.root / "targets" / "clean-a" / "index.js", "1;\n").parent,
                samples.write_infected_project(self.root / "targets" / "infected" / "app").parent,
                infected_repository,
                write(self.root / "targets" / "clean-b" / "lib" / "util.js", "2;\n").parent.parent,
                locked,
                clean_repository,
                write(self.root / "targets" / "loose" / "run.js", samples.loader_line() + "\n"),
                empty]

    def test_one_worker_several_and_as_many_as_the_machine_allows_give_mains_report(self):
        for workers in (["-j", "1"], ["-j", "4"], ["-j", "8"], []):
            with self.subTest(workers=workers):
                scanned = self.both(*self.targets, *workers, "-d", "reports", any_order=True, extra=self.older_database)
                self.assertEqual(scanned["status"], 1)
                self.assertIn("reports/latest.json", scanned["files"])
        self.both(*self.targets, "-j", "4", "--json", any_order=True)

    def test_the_worker_count_the_config_sets_gives_mains_report(self):
        for setting in ("3", "1", "auto"):
            with self.subTest(jobs=setting):
                config = write(self.root / "config" / f"jobs-{setting}.yml", f"settings:\n  jobs: {setting}\n")
                self.both(*self.targets, "-c", str(config), any_order=True, extra=self.older_database)

    def test_a_warning_the_advisory_database_gives_is_given_once_after_every_target(self):
        scanned = self.both(*self.targets, "-j", "4", any_order=True, extra=self.older_database)
        lines = scanned["stderr"].splitlines()
        warned = [index for index, line in enumerate(lines) if _OLDER_FORMAT in line]
        finished = [index for index, line in enumerate(lines) if line.startswith("  [?/")]
        self.assertEqual(len(warned), 1)
        self.assertEqual(len(finished), len(self.targets))
        self.assertGreater(warned[0], finished[-1])


if __name__ == "__main__":
    unittest.main()
