#!/usr/bin/env python3
"""A repository saw runs in cannot supply modules to the worker processes saw starts."""
from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

from stayawake.utils import env
from tests.support.hostile_repo import HostileRepoSandbox

_SRC = Path(__file__).resolve().parents[1] / "src"
_PLANTED = ("pickle", "linecache", "selectors", "socket")
"""Modules a spawned worker imports before it runs any of saw's code."""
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


class WorkerProcessesIgnoreTheWorkingDirectory(HostileRepoSandbox):
    def _run_in_a_repo_with_planted_modules(self, program: str) -> tuple[int, list[str]]:
        """Run `program` from a script outside a repository that holds look-alikes of Python's own
        modules, with that repository as its working directory. Returns its exit status and the
        look-alikes that were imported."""
        repo = self.new_repo("scanned")
        outside = self.owned(self.root / "outside")
        outside.mkdir()
        marker = outside / "imported"
        for name in _PLANTED:
            self.write(repo, f"{name}.py", f"open({str(marker)!r}, 'a').write({name!r} + '\\n')\n")
        script = outside / "run.py"
        script.write_text(program, encoding="utf-8")
        environment = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
        environment["PYTHONPATH"] = str(_SRC)
        run = subprocess.run([sys.executable, str(script)], cwd=repo, env=environment,
                             capture_output=True, text=True, timeout=120)
        imported = marker.read_text(encoding="utf-8").split() if marker.exists() else []
        return run.returncode, imported

    def test_saws_workers_import_nothing_from_the_repository(self):
        status, imported = self._run_in_a_repo_with_planted_modules(_SAW_WORKERS)
        self.assertEqual(imported, [])
        self.assertEqual(status, 0)

    def test_plain_spawn_workers_would_import_from_it(self):
        _, imported = self._run_in_a_repo_with_planted_modules(_PLAIN_SPAWN_WORKERS)
        self.assertTrue(imported)

    def test_an_unset_setting_is_unset_again_after_the_block(self):
        with env.running_in({}):
            with env.child_pythons_ignore_the_working_directory():
                self.assertEqual(os.environ.get(env.PYTHONSAFEPATH), "1")
            self.assertNotIn(env.PYTHONSAFEPATH, os.environ)

    def test_a_setting_already_made_comes_back_after_the_block(self):
        with env.running_in({env.PYTHONSAFEPATH: "x"}):
            with env.child_pythons_ignore_the_working_directory():
                pass
            self.assertEqual(os.environ.get(env.PYTHONSAFEPATH), "x")


if __name__ == "__main__":
    unittest.main()
