"""The Rust `saw audit` writes and exits exactly as main's does, as JSON and as text, on the same
prepared home folders: an empty one, one with findings, with `--verify`, `-f` and `--repo` signed
out. Main runs as its own process: some of its places are fixed when it loads. Main's warning
emoji is the render kit's icon in the Rust text. No test reaches a host."""
import os
import re
import shutil
import subprocess
import sys
import time
import unittest

from tests.support.rust_probe import REPO_ROOT, ProbeCase

_MAINS_WARNING_EMOJI = "⚠️"
# The variables a case sets for itself, blank unless it sets them: saw reads a blank one as unset.
_SET_BY_EACH_CASE = ("XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "SAW_ADVISORY_CACHE_DIR",
                     "STAYAWAKE_NO_STREAM", "NO_STREAM", "STAYAWAKE_STREAM", "GH_TOKEN", "GITHUB_TOKEN",
                     "GH_SECURITY_TOKEN", "NO_COLOR", "FORCE_COLOR")
# The process table changes between the two runs: its counts are not compared.
_PROCESS_COUNTS = re.compile(r"\d+ of \d+ running processes")
_PROCESS_NOTE = re.compile(r"\n  · \d+ of \d+ running processes.*", re.S)


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


@unittest.skipUnless(os.name == "posix", "the prepared homes are POSIX homes")
class AuditCommandMatchesMain(ProbeCase):
    package = "saw-cli"
    example = "audit_probe"
    maxDiff = None

    def setUp(self):
        super().setUp()
        self.home = self.work / "home"
        self.home.mkdir()

    def _lived_in(self):
        home = self.home
        _write(home / ".bashrc", "export PATH=$HOME/bin:$PATH\nalias ll='ls -l'\n")
        _write(home / ".ssh/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIProbeKey probe@host\n")
        _write(home / ".gitconfig", "[core]\n\tfsmonitor = /opt/monitor\n[credential]\n\thelper = store\n")
        _write(home / ".git-credentials", "https://u:t@github.com\n")
        _write(home / "actions-runner/.runner", "{}")
        _write(home / ".codex/config.toml", 'approval_policy = "never"\n')
        _write(home / ".config/systemd/user/probe.service", "[Service]\nExecStart=/opt/probe/run\n")

    def _variables(self) -> dict:
        """Return what a case sets over the suite's environment: its home, its blanks, and a signed-out
        GitHub CLI first on the path, which keeps main signed out too."""
        signed_out = self.work / "signed-out"
        if not signed_out.exists():
            _write(signed_out / "gh", "#!/bin/sh\nexit 1\n")
            (signed_out / "gh").chmod(0o755)
        return {**{name: "" for name in _SET_BY_EACH_CASE}, "HOME": str(self.home), "COLUMNS": "100",
                "PATH": f"{signed_out}{os.pathsep}{os.environ.get('PATH', '')}"}

    def _main(self, argv: list) -> dict:
        done = subprocess.run([sys.executable, "-m", "stayawake", *argv], cwd=REPO_ROOT,
                              env={**os.environ, **self._variables(), "PYTHONPATH": str(REPO_ROOT / "src")},
                              capture_output=True, text=True, timeout=600, check=False)
        return {"stdout": done.stdout, "stderr": done.stderr, "status": done.returncode}

    def _rust(self, argv: list) -> dict:
        request = {"argv": argv, "env": {**os.environ, **self._variables()}, "now": [int(time.time() * 1_000_000), 0]}
        return self.probe([request])[0]

    def _compare(self, argv: list) -> dict:
        """Run main and the Rust audit on copies of the same home, at the same path, and compare."""
        kept = self.work / "kept"
        shutil.copytree(self.home, kept, symlinks=True)
        main = self._main(argv)
        shutil.rmtree(self.home)
        shutil.copytree(kept, self.home, symlinks=True)
        shutil.rmtree(kept)
        rust = self._rust(argv)
        for side in (main, rust):
            if "--json" not in argv:
                self.assertRegex(side["stdout"], _PROCESS_NOTE)
                side["stdout"] = _PROCESS_NOTE.sub("", side["stdout"])
            side["stdout"] = _PROCESS_COUNTS.sub("N of M running processes", side["stdout"])
        main["stdout"] = main["stdout"].replace(_MAINS_WARNING_EMOJI, "⚠")
        self.assertEqual(rust, main)
        return main

    def test_an_empty_home(self):
        self.assertEqual(self._compare(["audit", "--json"])["status"], 3)
        self._compare(["audit"])

    def test_a_home_with_findings(self):
        self._lived_in()
        found = self._compare(["audit", "--json"])
        self.assertIn('"severity": "warning"', found["stdout"])
        self._compare(["audit"])
        self._compare(["audit", "-f"])

    def test_verify(self):
        self._lived_in()
        self._compare(["audit", "--verify", "--json"])
        self._compare(["audit", "--verify"])

    def test_repo_without_a_sign_in(self):
        self._lived_in()
        found = self._compare(["audit", "--repo", "probe/repo", "--json"])
        self.assertIn("Skipping the branch-protection check.", found["stderr"])
        self.assertIn("Skipping the branch-protection check.", self._compare(["audit", "--repo", "probe/repo", "-f"])["stdout"])


if __name__ == "__main__":
    unittest.main()
