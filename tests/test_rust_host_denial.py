"""saw-platform reads back a saw harden denial as main does: who holds it at each prepared path, what
an `lsattr` line says about the immutable flag, and this host's name and login name, with the
environment variables main reads first."""
import getpass
import json
import os
import shutil
import socket
import subprocess
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from stayawake.utils import hostdenial
from tests.support.rust_probe import built_example

LSATTR_OUTPUTS = [(0, "----i---------e------- /x\n"), (0, "--------------e------- /x\n"), (1, "----i--- /x\n"),
                  (0, ""), (0, "   \n"), (0, "--i1-- /x"), (0, "i"), (0, "éi-- /x"), (None, "----i--- /x"),
                  (0, "\t----i--\t/x")]


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix; Windows read-back is in crate tests")
class TheHostDenialReadBackMatchesMain(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example("saw-platform", "host_facts_probe")

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="host-denial-")).resolve()
        self.addCleanup(shutil.rmtree, self.root, True)

    def probe(self, request: dict):
        return json.loads(subprocess.run([str(self.tool)], input=json.dumps(request), capture_output=True, text=True,
                                         check=True).stdout)

    def test_each_prepared_path_reads_back_as_main_reads_it(self):
        (self.root / "empty").mkdir()
        (self.root / "full").mkdir()
        (self.root / "full" / "x").write_text("x")
        (self.root / "file").write_text("x")
        os.symlink(self.root / "empty", self.root / "link")
        locked = self.root / "locked"
        locked.mkdir()
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o755)
        paths = [str(self.root / name) for name in ("empty", "full", "file", "link", "missing", "locked")]
        main = [[hostdenial.held_by(Path(p)), hostdenial.held_by_us(Path(p))] for p in paths]
        self.assertEqual(main, self.probe({"action": "held_by", "paths": paths, "environment": dict(os.environ)}))

    def test_what_this_host_s_lsattr_prints_reads_as_main_reads_it(self):
        if not shutil.which("lsattr") or not os.access("/usr/bin/lsattr", os.X_OK):
            self.skipTest("lsattr is not installed")
        (self.root / "empty").mkdir()
        done = subprocess.run(["/usr/bin/lsattr", "-d", "--", str(self.root / "empty")], capture_output=True, text=True)
        self.assertEqual(hostdenial.immutable(self.root / "empty"),
                         self.probe({"action": "lsattr", "outputs": [[done.returncode, done.stdout]]})[0])

    def test_each_lsattr_line_reads_as_main_reads_it(self):
        main = []
        for code, output in LSATTR_OUTPUTS:
            finished = types.SimpleNamespace(returncode=code, stdout=output)
            with mock.patch.object(hostdenial.sys, "platform", "linux"), \
                 mock.patch.object(hostdenial, "_attr_tool", return_value="/usr/bin/lsattr"), \
                 mock.patch.object(hostdenial.subprocess, "run", return_value=finished):
                main.append(hostdenial.immutable(self.root))
        self.assertEqual(main, self.probe({"action": "lsattr", "outputs": [list(case) for case in LSATTR_OUTPUTS]}))
        self.assertIn(True, main)

    def test_the_host_and_login_names_are_the_ones_main_reads(self):
        base = {key: value for key, value in os.environ.items() if key not in ("LOGNAME", "USER", "LNAME", "USERNAME")}
        for named in ({}, {"USERNAME": "fourth"}, {"LNAME": "third", "USERNAME": "fourth"}, {"USER": "", "LNAME": "third"},
                      {"LOGNAME": "first", "USER": "second"}):
            with self.subTest(named=named), mock.patch.dict(os.environ, {**base, **named}, clear=True):
                answer = self.probe({"action": "names", "environment": dict(os.environ)})
                self.assertEqual(answer, {"host_name": [ord(c) for c in socket.gethostname()], "login_name": getpass.getuser()})


if __name__ == "__main__":
    unittest.main()
