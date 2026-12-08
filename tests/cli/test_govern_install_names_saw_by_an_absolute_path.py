#!/usr/bin/env python3
"""`saw govern install` tells the stand-in where saw is by an absolute path, or refuses to place it."""
from __future__ import annotations

import io
import unittest
from contextlib import redirect_stderr
from unittest import mock

from stayawake.bots.security import hookscript
from stayawake.cli.commands import govern
from stayawake.utils import exitcodes, own_command
from tests.support.scratchroot import OwnTempRoot


_MODULE_FILE = "/opt/saw/lib/stayawake/__main__.py"


class GovernInstallNamesSawByAnAbsolutePath(OwnTempRoot):
    def _install(self, *, started_from: str | None, found: str | None):
        ran = mock.Mock(return_value=mock.Mock(returncode=0))
        err = io.StringIO()
        with mock.patch.object(govern, "standin_binary", return_value="/opt/saw/saw-git-standin"), \
                mock.patch.object(own_command, "started_from", return_value=started_from), \
                mock.patch.object(hookscript, "saw_executable", return_value=found), \
                mock.patch.object(hookscript, "runs", side_effect=lambda path: path != _MODULE_FILE), \
                mock.patch.object(govern.subprocess, "run", ran), redirect_stderr(err):
            code = govern._run_placement("install")
        return code, ran, err.getvalue()

    def test_the_path_saw_was_started_from_is_passed(self):
        _, ran, _ = self._install(started_from="/opt/saw/bin/saw", found="/usr/bin/saw")
        self.assertEqual(ran.call_args.args[0], ["/opt/saw/saw-git-standin", "install", "--saw", "/opt/saw/bin/saw"])

    def test_a_relative_start_falls_back_to_the_saw_the_hooks_run(self):
        _, ran, _ = self._install(started_from=None, found="/usr/bin/saw")
        self.assertEqual(ran.call_args.args[0], ["/opt/saw/saw-git-standin", "install", "--saw", "/usr/bin/saw"])

    def test_a_start_from_a_file_that_does_not_run_falls_back_too(self):
        _, ran, _ = self._install(started_from=_MODULE_FILE, found="/usr/bin/saw")
        self.assertEqual(ran.call_args.args[0], ["/opt/saw/saw-git-standin", "install", "--saw", "/usr/bin/saw"])

    def test_with_no_saw_to_name_it_refuses_and_says_why(self):
        code, ran, err = self._install(started_from=None, found=None)
        self.assertEqual(code, exitcodes.DID_NOT_RUN)
        ran.assert_not_called()
        self.assertIn("cannot tell where this saw is installed", err)


if __name__ == "__main__":
    unittest.main()
