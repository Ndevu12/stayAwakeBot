#!/usr/bin/env python3
"""Text handed to a pager that did not take it is written by saw itself, and text a pager took is
never written a second time."""
from __future__ import annotations

import io
import os
import shlex
import subprocess
import sys
import threading
import unittest
from unittest import mock

from stayawake.utils import pager
from tests.support.scratchroot import OwnTempRoot

FITS_THE_PIPE = "line\n" * 2000
LARGER_THAN_THE_PIPE = "line\n" * 100_000
_LONGEST_A_PAGE_MAY_TAKE = 60

_PAGERS = {
    "killed_before_reading": "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n",
    "killed_after_reading_part": "import os, signal\nos.read(0, 1000)\nos.kill(os.getpid(), signal.SIGKILL)\n",
    "ends_without_reading": "raise SystemExit(0)\n",
    "fails_without_reading": "raise SystemExit(1)\n",
    "ends_after_reading_part": "import os\nos.read(0, 1000)\n",
    "reads_everything": "import sys\nsys.stdin.buffer.read()\n",
}


class APagerProgram(OwnTempRoot):
    """Pagers that are real programs, each started from its own file."""

    def setUp(self):
        super().setUp()
        self.commands = {}
        for name, source in _PAGERS.items():
            program = self.tmp / f"{name}.py"
            program.write_text(source, encoding="utf-8")
            argv = [sys.executable, "-I", str(program)]
            self.commands[name] = (subprocess.list2cmdline(argv) if sys.platform == "win32"
                                   else shlex.join(argv))
        self.under_a_shell = self.tmp / "under_a_shell.sh"
        self.under_a_shell.write_text('"$@"\nexit $?\n', encoding="utf-8")

    def written_by_saw(self, pager_name: str, text: str) -> str:
        """Page `text` through the named pager. Returns what saw wrote itself."""
        out, finished = io.StringIO(), threading.Event()

        def paging():
            pager.page(text, enabled=True, out=out)
            finished.set()

        command = self.commands.get(pager_name, pager_name)
        with mock.patch.dict(os.environ, {"PAGER": command, "LINES": "5"}):
            threading.Thread(target=paging, daemon=True).start()
            self.assertTrue(finished.wait(_LONGEST_A_PAGE_MAY_TAKE), "saw did not end after the pager did")
        return out.getvalue()


class OnEverySystem(APagerProgram):

    def test_a_pager_quit_part_way_through_a_long_text_gets_no_second_copy(self):
        self.assertEqual(self.written_by_saw("ends_after_reading_part", LARGER_THAN_THE_PIPE), "")

    def test_a_pager_that_read_everything_and_ended_gets_no_second_copy(self):
        for text in (FITS_THE_PIPE, LARGER_THAN_THE_PIPE):
            with self.subTest(size=len(text)):
                self.assertEqual(self.written_by_saw("reads_everything", text), "")


@unittest.skipIf(sys.platform == "win32", "a pager ended by a signal and a pipe read back are POSIX's own")
class WherePipesCanBeReadBack(APagerProgram):

    def test_a_pager_killed_before_it_reads_leaves_the_text_to_saw(self):
        for text in (FITS_THE_PIPE, LARGER_THAN_THE_PIPE):
            with self.subTest(size=len(text)):
                self.assertEqual(self.written_by_saw("killed_before_reading", text), text)

    def test_a_pager_killed_after_reading_part_leaves_the_text_to_saw(self):
        for text in (FITS_THE_PIPE, LARGER_THAN_THE_PIPE):
            with self.subTest(size=len(text)):
                self.assertEqual(self.written_by_saw("killed_after_reading_part", text), text)

    def test_a_pager_killed_under_a_shell_that_reports_it_leaves_the_text_to_saw(self):
        for name in ("killed_before_reading", "killed_after_reading_part"):
            with self.subTest(pager=name):
                command = shlex.join(["sh", str(self.under_a_shell), *shlex.split(self.commands[name])])
                self.assertEqual(self.written_by_saw(command, FITS_THE_PIPE), FITS_THE_PIPE)

    def test_a_pager_that_ends_without_reading_leaves_the_text_to_saw(self):
        for text in (FITS_THE_PIPE, LARGER_THAN_THE_PIPE):
            with self.subTest(size=len(text)):
                self.assertEqual(self.written_by_saw("ends_without_reading", text), text)

    def test_a_pager_quit_after_reading_part_of_a_short_text_gets_no_second_copy(self):
        self.assertEqual(self.written_by_saw("ends_after_reading_part", FITS_THE_PIPE), "")

    def test_the_pipe_windows_uses_leaves_the_text_to_saw_only_after_a_failed_pager(self):
        took = {name: pager._shown_through_the_pagers_own_pipe(self.commands[name], LARGER_THAN_THE_PIPE,
                                                               windows=False)
                for name in ("fails_without_reading", "ends_without_reading", "ends_after_reading_part",
                             "reads_everything")}
        self.assertEqual(took, {"fails_without_reading": False, "ends_without_reading": True,
                                "ends_after_reading_part": True, "reads_everything": True})


if __name__ == "__main__":
    unittest.main()
