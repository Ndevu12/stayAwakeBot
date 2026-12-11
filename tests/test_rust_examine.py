"""The engine examines a target and judges it as main's scan of a target does, with the matchers
that need no advisory store. A file one matcher cannot read is recorded unread and every
other finding is kept, where main loses the whole target."""
import shutil
import tempfile
import unittest
from pathlib import Path

from tests.support import samples
from tests.support.editor_task_cases import write_task_cases
from tests.support.examination import mains_result, rusts_result
from tests.support.rust_probe import built_example
from tests.support.workflow_cases import write_workflow_cases

UNREADABLE_WORKFLOW = ".github/workflows/build.yml"


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class ExaminationMatchesMain(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-engine", "examine_probe")

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="examine-")).resolve()
        self.addCleanup(shutil.rmtree, self.root, True)
        samples.write_infected_project(self.root)

    def rusts_result(self, include_only=None, root=None) -> dict:
        return rusts_result(self.tool, root or self.root, include_only)

    def test_the_infected_sample_is_judged_as_main_judges_it(self):
        main = mains_result(self.root)
        self.assertTrue(main["findings"])
        self.assertEqual(main, self.rusts_result())

    def test_a_narrowed_examination_reads_the_whole_target_for_its_whole_target_matchers(self):
        tasks = write_task_cases(self.root / "tasks")
        narrowed = ["web/package.json"]
        main = mains_result(tasks, narrowed)
        self.assertTrue(any(finding["path"] not in narrowed for finding in main["findings"]))
        self.assertEqual(main, self.rusts_result(narrowed, tasks))

    def test_a_file_one_matcher_cannot_read_keeps_every_other_finding(self):
        write_workflow_cases(self.root)
        readable = mains_result(self.root)
        self.assertTrue(any(finding["path"].startswith(".github/") for finding in readable["findings"]))
        workflow = self.root / UNREADABLE_WORKFLOW
        workflow.parent.mkdir(parents=True, exist_ok=True)
        workflow.write_text("on: !!int x\njobs: {}\n")
        with self.assertRaises(Exception):
            mains_result(self.root)
        rust = self.rusts_result()
        self.assertEqual(readable["findings"], rust["findings"])
        self.assertIn(UNREADABLE_WORKFLOW, rust["error"])


if __name__ == "__main__":
    unittest.main()
