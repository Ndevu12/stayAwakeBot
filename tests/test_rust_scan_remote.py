"""The Rust `saw scan --remote owner/name` clones and scans each named GitHub repository the way main does. No network
is reached: `tests.support.remote_stand_in` serves each clone from this machine. Main's clone and the Rust one both
run under the operator-push context, which keeps the operator's settings and ssh command and allows only https and
ssh: both sides honour the rewrite. The infected samples are built at runtime."""
import json
import os
import shutil
import unittest

from tests.support.gitrepo import GitSandbox
from tests.support.remote_stand_in import GithubServedHere
from tests.support.rust_probe import built_example
from tests.support.scan_report_sides import BothSides


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class RemoteRepositoriesAreScannedAsMainScansThem(GithubServedHere, BothSides, GitSandbox):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-cli", "scan_probe")

    def setUp(self):
        super().setUp()
        self.serve("your-org/clean-repo")
        self.serve("your-org/infected-repo", infected=True)

    def remote(self, *argv: str, **options) -> dict:
        """Run both sides of a remote scan line and require the same streams, status and files, with no
        clone left behind. Gives main's run."""
        scanned = self.both(*argv, extra=self.git_setup, **options)
        self.assertNotIn("via gh", scanned["stderr"])
        self.assertEqual(sorted(self.root.glob("saw-run-*/a-remote-scan/*")), [])
        return scanned

    def test_one_clean_repository(self):
        for output in ([], ["--json"], ["-d", "reports"]):
            with self.subTest(output=output):
                scanned = self.remote("--remote", "your-org/clean-repo", *output)
                self.assertEqual(scanned["status"], 0)
                self.assertIn("(1 named repo(s), via anonymous)", scanned["stderr"])
        report = json.loads(self.remote("--remote", "your-org/clean-repo", "--json")["stdout"])
        self.assertEqual([(each["target"], each["source"]) for each in report["results"]], [("your-org/clean-repo", "remote")])

    def test_one_infected_repository(self):
        for output in ([], ["--json"], ["-d", "reports"], ["--deadline", "600"]):
            with self.subTest(output=output):
                self.assertEqual(self.remote("--remote", "your-org/infected-repo", *output)["status"], 1)

    def test_several_repositories_with_one_worker_and_with_the_machines_count(self):
        slugs = ["your-org/infected-repo", "your-org/clean-repo", "your-org/clean-repo"]
        for workers in (["-j", "1"], ["-j", "4"], []):
            with self.subTest(workers=workers):
                scanned = self.remote("--remote", *slugs, *workers, "-d", "reports", any_order=True)
                self.assertEqual(scanned["status"], 1)
                self.assertIn("Scanning 2 GitHub repositories (3 named repo(s)", scanned["stderr"])
        self.remote("--remote", *slugs, "--json", any_order=True)

    def test_a_repository_no_transport_can_clone(self):
        scanned = self.remote("--remote", "your-org/missing-repo", "your-org/clean-repo", any_order=True)
        self.assertEqual(scanned["status"], 2)
        self.assertIn("your-org/missing-repo — clone failed", scanned["stderr"])
        self.remote("--remote", "your-org/missing-repo", "--json")

    def test_progress_events_for_remote_repositories(self):
        def without_heartbeats(stderr: str) -> str:
            return "\n".join(line for line in stderr.split("\n") if '"event": "progress"' not in line)
        self.remote("--remote", "your-org/infected-repo", "--progress", "jsonl", normalise=without_heartbeats)

    def test_what_is_not_a_slug_and_what_names_no_slug(self):
        local = str(self.root / "served")
        for argv in (["--remote", "./a/b"], ["--remote", "your-org/clean-repo", local], ["--remote", "-p", local],
                     ["--remote", "not-a-slug", "your org/x"], ["--remote"], ["--remote", "--history", "your-org/x"]):
            with self.subTest(argv=argv):
                scanned = self.remote(*argv)
                self.assertIn(scanned["status"], (0, 2))



if __name__ == "__main__":
    unittest.main()
