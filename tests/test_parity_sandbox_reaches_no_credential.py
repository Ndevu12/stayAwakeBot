"""A parity row's sandbox reaches none of the operator's credentials."""

import os
import shutil
import subprocess
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from tests.support.parity.sandbox import Sandbox

TOKEN_ROUTES = {"GH_TOKEN": "t", "GITHUB_TOKEN": "t", "GH_ENTERPRISE_TOKEN": "t",
                "GITHUB_ENTERPRISE_TOKEN": "t", "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/0/bus",
                "SOME_TOOL_TOKEN": "t", "AWS_SECRET_ACCESS_KEY": "t", "SSH_AUTH_SOCK": "/tmp/agent"}


class TheSandboxHoldsNoCredential(unittest.TestCase):

    def test_no_token_or_keyring_route_is_inherited(self):
        with tempfile.TemporaryDirectory() as root, unittest.mock.patch.dict(os.environ, TOKEN_ROUTES):
            environment = Sandbox(Path(root) / "side").environment
        self.assertEqual(sorted(set(TOKEN_ROUTES) & set(environment) - {"DBUS_SESSION_BUS_ADDRESS"}), [])
        self.assertEqual(environment["DBUS_SESSION_BUS_ADDRESS"], "disabled:")

    @unittest.skipUnless(shutil.which("gh"), "gh is not installed here")
    def test_gh_finds_no_sign_in_inside_it(self):
        with tempfile.TemporaryDirectory() as root:
            sandbox = Sandbox(Path(root) / "side")
            asked = subprocess.run(["gh", "auth", "token"], env=sandbox.environment, cwd=sandbox.folder,
                                   capture_output=True, text=True, timeout=30, check=False)
        self.assertNotEqual(asked.returncode, 0, "gh found a sign-in inside the sandbox")
        self.assertEqual(asked.stdout.strip(), "")


if __name__ == "__main__":
    unittest.main()
