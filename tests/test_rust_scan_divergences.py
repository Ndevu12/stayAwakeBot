"""The Rust `saw scan` judges as main does the cases where main's commands were once seen to judge one tree
differently: a folder whose own config would hide a finding, an infected tree with a file no one can read, and a
finding under a name git quotes. The infected samples are built at runtime."""
import json
import os
import shutil
import unittest

from tests.support import samples
from tests.support.gitrepo import GitSandbox
from tests.support.isolation import PREFIX, environment_for
from tests.support.rust_probe import built_example
from tests.support.scan_report_runs import environment, mains_run, rusts_run
from tests.support.scan_report_sides import BothSides

NOT_READ_NOTE = ("note: config/security.yml in this directory was not read; saw reads only the config you name "
                 "with -c, or the one you installed its hooks with.")


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class ScanJudgesTheTreeWhereMainsCommandsDisagreed(BothSides, GitSandbox):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-cli", "scan_probe")

    def setUp(self):
        super().setUp()
        self.home = self.owned(self.root / f"{PREFIX}case")
        self.out = self.owned(self.root / "out")
        self.kept_home = self.home / ".local" / "state" / "saw" / "reports"

    def infected_repository(self, name: str, folder: str = "app"):
        """Build a repository holding an infected project in one of its folders. Gives the repository."""
        repo = self.new_repo(name)
        samples.write_infected_project(repo / folder)
        self.commit(repo, "files")
        return repo

    def verdicts(self, answer: dict) -> list:
        """Read each target's verdict from a `--json` run. Gives them in order."""
        return [result["verdict"] for result in json.loads(answer["stdout"])["results"]]

    def test_the_scanned_folders_own_config_hides_nothing_as_main_reads_it(self):
        repo = self.infected_repository("own-config")
        (repo / "config").mkdir()
        (repo / "config" / "security.yml").write_text("settings:\n  exclude_dirs: [app]\n")
        variables = environment({**environment_for(self.home), "TMPDIR": str(self.root)}, {})
        for output in ([], ["--json"]):
            with self.subTest(output=output):
                mains = mains_run([".", "--no-stream", *output], variables, repo)
                rusts = rusts_run(self.probe, [".", "--no-stream", *output], variables, repo)
                self.assertEqual({key: rusts[key] for key in ("stdout", "stderr", "status")},
                                 {key: mains[key] for key in ("stdout", "stderr", "status")})
                self.assertEqual(rusts["status"], 1)
                self.assertIn(NOT_READ_NOTE, rusts["stderr"])

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root reads every file")
    def test_an_infected_tree_with_a_file_no_one_can_read_is_infected_as_main_says(self):
        repo = self.infected_repository("unreadable")
        locked = repo / "app" / "locked.js"
        locked.write_text("module.exports = 1;\n")
        locked.chmod(0o000)
        self.addCleanup(locked.chmod, 0o600)
        for output in ([], ["--json"]):
            with self.subTest(output=output):
                scanned = self.both(str(repo), *output)
                self.assertEqual(scanned["status"], 1)

    def test_a_finding_under_a_name_git_quotes_is_found_as_main_finds_it(self):
        repo = self.infected_repository("quoted-name", folder="dép")
        scanned = self.both(str(repo), "--json")
        self.assertEqual(self.verdicts(scanned), ["infected"])


if __name__ == "__main__":
    unittest.main()
