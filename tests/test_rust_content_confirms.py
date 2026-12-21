"""The engine answers whether content written alone at a path still confirms a payload as main's
remediation oracle answers: the same signature, none, or the same reason it went unjudged."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security.remediation.oracle import content_confirms, payload_matchers
from stayawake.bots.security.signatures import load_signatures
from stayawake.bots.security.targets.base import ScanOptions
from tests.support import samples
from tests.support.rust_probe import built_example

LOCKFILE = '{"name":"app","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.4"}}}\n'


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class ContentIsJudgedAsMainJudgesIt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-engine", "content_confirms_probe")

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="content-confirms-")).resolve()
        self.addCleanup(shutil.rmtree, self.work, True)
        self.home = self.work / "home"
        self.home.mkdir()

    def mains_answers(self, cases: list[tuple[bytes, str, bool]]) -> list:
        """Ask main's oracle about each case. Takes the cases. Returns main's answers."""
        payload = payload_matchers(load_signatures())
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}):
            return [content_confirms(content, path, payload, [], ScanOptions(), is_symlink=link)
                    for content, path, link in cases]

    def rusts_answers(self, cases: list[tuple[bytes, str, bool]]) -> list:
        """Ask the engine's probe about each case. Takes the cases. Returns its answers."""
        config = self.work / "saw.yml"
        config.write_text("{}\n")
        request = {"config": str(config),
                   "cases": [{"content_hex": content.hex(), "path": path, "link": link} for content, path, link in cases]}
        answer = subprocess.run([str(self.tool)], input=json.dumps(request), capture_output=True, text=True,
                                check=True, cwd=self.work, env={**os.environ, "HOME": str(self.home)})
        return json.loads(answer.stdout)

    def both(self, cases: list[tuple[bytes, str, bool]]) -> list:
        """Ask main and the engine about each case, and require the same answers. Returns main's."""
        main = self.mains_answers(cases)
        self.assertEqual(main, self.rusts_answers(cases))
        return main

    def test_an_infected_sample_confirms_and_clean_content_does_not(self):
        loader = samples.loader_line().encode()
        postcss = samples.INFECTED_PROJECT["postcss.config.mjs"]().encode()
        answers = self.both([(loader, "app/run.js", False), (postcss, "postcss.config.mjs", False),
                             (b"export const two = 1 + 1;\n", "app/run.js", False)])
        self.assertTrue(answers[0] and answers[1])
        self.assertIsNone(answers[2])

    def test_a_finding_counts_only_at_the_path_asked_about(self):
        tasks = samples.INFECTED_PROJECT[".vscode/tasks.json"]().encode()
        manifest = samples.INFECTED_PROJECT["package.json"]().encode()
        self.both([(tasks, ".vscode/tasks.json", False), (tasks, "notes/tasks.json", False),
                   (manifest, "package.json", False), (manifest, "docs/package.json.txt", False)])

    def test_a_lockfile_that_would_only_raise_an_advisory_answers_none(self):
        self.assertEqual(self.both([(LOCKFILE.encode(), "package-lock.json", False)]), [None])

    def test_a_link_is_judged_by_what_it_names(self):
        sink = str(self.home / ".ssh" / "authorized_keys").encode()
        answers = self.both([(sink, "keys", True), (b"README.md", "docs/readme-link", True)])
        self.assertTrue(answers[0])
        self.assertIsNone(answers[1])

    def test_content_that_cannot_be_written_goes_unjudged(self):
        self.assertEqual(self.both([(b"a\x00b", "link", True), (b"x", "", False)]),
                         ["materialize-error", "materialize-error"])


if __name__ == "__main__":
    unittest.main()
