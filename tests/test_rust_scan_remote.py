"""The Rust `saw scan --remote owner/name` clones and scans each named GitHub repository the way main does. No
network is reached: a sandboxed global git config rewrites every GitHub address to an ssh address on a stand-in
host, and a stand-in ssh command serves the clone from a repository on this machine. Main's clone and the Rust
one both run under the operator-push context, which keeps the operator's settings and ssh command and allows
only https and ssh: both sides honour the rewrite. The infected samples are built at runtime."""
import json
import os
import shutil
import unittest
from pathlib import Path
from unittest import mock

from tests.support import samples
from tests.support.gitrepo import GitSandbox
from tests.support.rust_probe import built_example
from tests.support.scan_report_sides import BothSides

# Variables that can give either side a GitHub sign-in: none may reach a test.
SIGN_IN_PREFIXES = ("GH_", "GITHUB_")
STAND_IN_SSH = ("#!/bin/sh\n"
                "# Serves a clone from this machine: the host is ignored, the path asked for is served.\n"
                "eval \"exec git upload-pack ${2#git-upload-pack }\"\n")


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "cargo is not installed")
class RemoteRepositoriesAreScannedAsMainScansThem(BothSides, GitSandbox):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.probe = built_example("saw-cli", "scan_probe")

    def setUp(self):
        super().setUp()
        signed_out = mock.patch.dict(os.environ)
        signed_out.start()
        self.addCleanup(signed_out.stop)
        for name in [name for name in os.environ if name.startswith(SIGN_IN_PREFIXES)]:
            del os.environ[name]
        self.home = self.owned(self.root / "home")
        self.out = self.owned(self.root / "out")
        self.kept_home = self.home / ".local" / "state" / "saw" / "reports"
        self.served = self.owned(self.root / "served")
        clean = self.new_repo("served/your-org/clean-repo.git")
        self.write(clean, "index.js", "console.log('hello');\n")
        self.commit(clean, "files")
        infected = self.new_repo("served/your-org/infected-repo.git")
        samples.write_infected_project(infected / "app")
        self.commit(infected, "files")
        ssh = self.owned(self.root / "bin" / "stand-in-ssh")
        ssh.parent.mkdir()
        ssh.write_text(STAND_IN_SSH)
        ssh.chmod(0o755)
        config = self.owned(self.root / "gitconfig")
        config.write_text(f"[url \"ssh://stand-in-host{self.served}/\"]\n"
                          "\tinsteadOf = https://github.com/\n\tinsteadOf = git@github.com:\n"
                          "[ssh]\n\tvariant = simple\n")
        self.git_setup = {"GIT_CONFIG_GLOBAL": str(config), "GIT_CONFIG_NOSYSTEM": "1", "GIT_SSH_COMMAND": str(ssh)}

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

    def test_zz_temporary_diagnosis_of_mains_worker_clone(self):
        """Show what git does in main's worker clone on this system, for one diagnostic run."""
        from tests.support.isolation import environment_for
        from tests.support.scan_report_runs import environment, mains_run, reset
        notes = []
        for workers in ("1", "2"):
            trace = self.root / f"trace2-{workers}.json"
            reset(self.out, self.kept_home)
            self.out.mkdir()
            variables = environment({**environment_for(self.home), "TMPDIR": str(self.root)},
                                    {**self.git_setup, "GIT_TRACE2_EVENT": str(trace),
                                     "GIT_TRACE2_ENV_VARS": "GIT_CONFIG_GLOBAL,GIT_CONFIG_NOSYSTEM,GIT_CONFIG_SYSTEM,HOME,XDG_CONFIG_HOME,GIT_SSH_COMMAND,GIT_CONFIG_COUNT,GIT_CONFIG_PARAMETERS,TMPDIR",
                                     "GIT_TRACE2_CONFIG_PARAMS": "url.*,ssh.variant,include.*"})
            run = mains_run(["--remote", "your-org/clean-repo", "your-org/infected-repo", "-j", workers], variables, self.out)
            events = []
            if trace.exists():
                for line in trace.read_text(errors="replace").splitlines():
                    event = json.loads(line)
                    if event.get("event") in ("def_param", "error", "child_start") or (event.get("event") == "start" and workers == "2"):
                        events.append({k: event.get(k) for k in ("event", "argv", "msg", "param", "value", "scope")})
            notes.append(f"-j {workers}: status {run['status']} trace={trace.exists()} stderr={run['stderr'][-300:]!r}")
            notes.extend(json.dumps(e)[:2000] for e in events[:30])
        self.fail("DIAGNOSIS\n" + "\n".join(notes))


if __name__ == "__main__":
    unittest.main()
