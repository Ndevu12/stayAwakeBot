#!/usr/bin/env python3
"""A folder saw runs in cannot supply modules to the worker processes saw starts."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from stayawake.utils import env

_SRC = Path(__file__).resolve().parents[1] / "src"
_PLANTED = ("pickle", "linecache", "selectors", "socket")
_SAW_WORKERS = """
from stayawake.utils import parallel
if __name__ == "__main__":
    parallel.run_ordered(abs, [1, 2, 3, 4], jobs=2, backend=parallel.PROCESS)
"""
_PLAIN_SPAWN_WORKERS = """
import concurrent.futures, multiprocessing
if __name__ == "__main__":
    with concurrent.futures.ProcessPoolExecutor(2, mp_context=multiprocessing.get_context("spawn")) as pool:
        list(pool.map(abs, [1, 2, 3, 4]))
"""


def _run_in_a_folder_with_planted_modules(program: str) -> tuple[int, list[str]]:
    """Run `program` with a folder holding look-alikes of Python's own modules as its working
    directory. Returns its exit status and the look-alikes that were imported."""
    with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryDirectory() as scripts:
        marker = Path(scripts) / "imported"
        for name in _PLANTED:
            (Path(folder) / f"{name}.py").write_text(
                f"open({str(marker)!r}, 'a').write({name!r} + '\\n')\n", encoding="utf-8")
        script = Path(scripts) / "run.py"
        script.write_text(program, encoding="utf-8")
        environment = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
        environment["PYTHONPATH"] = str(_SRC)
        run = subprocess.run([sys.executable, str(script)], cwd=folder, env=environment,
                             capture_output=True, text=True, timeout=120)
        imported = marker.read_text(encoding="utf-8").split() if marker.exists() else []
        return run.returncode, imported


class WorkerProcessesIgnoreTheWorkingDirectory(unittest.TestCase):
    def test_saws_workers_import_nothing_from_the_folder(self):
        status, imported = _run_in_a_folder_with_planted_modules(_SAW_WORKERS)
        self.assertEqual(imported, [])
        self.assertEqual(status, 0)

    def test_plain_spawn_workers_would_import_from_it(self):
        _, imported = _run_in_a_folder_with_planted_modules(_PLAIN_SPAWN_WORKERS)
        self.assertTrue(imported)


class TheSettingIsScopedToTheBlock(unittest.TestCase):
    def test_an_unset_value_is_unset_again(self):
        with env.running_in({}):
            with env.child_pythons_ignore_the_working_directory():
                self.assertEqual(os.environ.get(env.PYTHONSAFEPATH), "1")
            self.assertNotIn(env.PYTHONSAFEPATH, os.environ)

    def test_a_value_already_set_comes_back(self):
        with env.running_in({env.PYTHONSAFEPATH: "x"}):
            with env.child_pythons_ignore_the_working_directory():
                pass
            self.assertEqual(os.environ.get(env.PYTHONSAFEPATH), "x")


if __name__ == "__main__":
    unittest.main()
