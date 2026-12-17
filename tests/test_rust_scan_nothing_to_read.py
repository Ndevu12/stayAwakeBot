"""The Rust `saw scan` carries no verdict for a folder outside a repository holding only folders and pipes, reads
a file with nothing in it, a link and a repository, and gives a folder of many pipes the same answer on one worker
as on several."""
import json
import os
import shutil
import unittest

from stayawake.bots.security.service.workers import NOTHING_TO_READ
from tests.support.gitrepo import GitSandbox
from tests.support.isolation import PREFIX, environment_for
from tests.support.rust_probe import built_example
from tests.support.scan_report_runs import environment, mains_run, rusts_run
from tests.support.scan_report_sides import BothSides

_ENTRIES_MAIN_READS_ON_SEVERAL_WORKERS = 300


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class AFolderWithNothingToReadCarriesNoVerdict(BothSides, GitSandbox):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-cli", "scan_probe")

    def setUp(self):
        super().setUp()
        self.home = self.owned(self.root / f"{PREFIX}case")
        self.home.mkdir(parents=True)
        self.out = self.owned(self.root / "out")
        self.kept_home = self.home / ".local" / "state" / "saw" / "reports"

    def errors(self, answer: dict) -> list:
        """Read each target's error from a `--json` run. Gives them in order."""
        return [result["error"] for result in json.loads(answer["stdout"])["results"]]

    def folder(self, name: str):
        """Make an empty folder under the case. Takes its name. Gives it."""
        made = self.owned(self.root / name)
        made.mkdir(parents=True)
        return made

    def test_a_folder_of_folders_and_pipes_carries_no_verdict(self):
        folder = self.folder("pipes")
        (folder / "inner").mkdir()
        os.mkfifo(folder / "pipe")
        self.assertEqual(self.errors(self.both(str(folder), "--json")), [NOTHING_TO_READ])

    def test_an_empty_file_a_link_and_a_repository_are_read(self):
        empty = self.folder("empty-file")
        (empty / "a.js").write_text("")
        linked = self.folder("link")
        (linked / "gone.js").symlink_to(linked / "absent.js")
        repository = self.new_repo("bare-repository")
        (repository / "inner").mkdir()
        for target in (empty, linked, repository):
            with self.subTest(target=target.name):
                self.assertNotEqual(self.errors(self.both(str(target), "--json")), [NOTHING_TO_READ])

    def test_a_folder_of_pipes_read_on_several_workers_carries_no_verdict_where_main_calls_it_clean(self):
        folder = self.folder("many-pipes")
        for index in range(_ENTRIES_MAIN_READS_ON_SEVERAL_WORKERS):
            os.mkfifo(folder / f"pipe{index}")
        variables = environment({**environment_for(self.home), "TMPDIR": str(self.root)}, {})
        for workers, mains_error in ((["-j", "1"], NOTHING_TO_READ), (["-j", "4"], None)):
            with self.subTest(workers=workers):
                arguments = [str(folder), "--json", "--no-stream", *workers]
                self.assertEqual(self.errors(mains_run(arguments, variables, self.root)), [mains_error])
                self.assertEqual(self.errors(rusts_run(self.probe, arguments, variables, self.root)), [NOTHING_TO_READ])


if __name__ == "__main__":
    unittest.main()
