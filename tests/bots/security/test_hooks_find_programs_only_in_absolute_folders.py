#!/usr/bin/env python3
"""saw's hook scripts find the programs they run only in PATH's absolute folders: a program in the
folder git runs them in, or in a folder PATH names relatively, never runs in their place. The person's
own hook still runs with the PATH git gave the hook, and a hook the saw before this one installed is
recognised as saw's and brought up to date."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shlex
import subprocess
from pathlib import Path
from unittest import mock

from stayawake.bots.security import hook, hookscript
from tests.bots.security.test_hook import _Isolated

_SHELLS = [s for s in ("/bin/sh", "/bin/dash", "/bin/bash") if os.access(s, os.X_OK)]
_PLANTED = ("git", "cat", "dirname")
_ARGS = ["origin", "url with space", "1"]
_GIVEN = ("a" * 40 + " " + "b" * 40 + "\n").encode()
_SHIPPED = Path(__file__).parent / "data" / "hook_scripts_earlier_saws_installed.json"


def _executable(path: Path, text: str) -> Path:
    path.write_text(text)
    os.chmod(path, 0o755)
    return path


class _InstalledHooks(_Isolated):
    def setUp(self):
        super().setUp()
        self.saw = _executable(self.home / "saw", f'#!/bin/sh\nprintf "%s\\n" "$@" > "{self.home}/saw-args"\n'
                                                  'cat >/dev/null\nexit 0\n')
        self._install()
        self.hooks = hook._hooks_dir()
        self.here = self.home / "work"
        self.ran = self.home / "planted-ran"
        for folder in (self.here, self.here / "relative"):
            folder.mkdir(parents=True)
            for name in _PLANTED:
                _executable(folder / name, f'#!/bin/sh\necho "$0" >> "{self.ran}"\n')
        absolute = [d for d in os.environ.get("PATH", "").split(os.pathsep) if os.path.isabs(d)]
        self.given_path = os.pathsep.join(["", "relative", *absolute])

    def _install(self) -> str:
        with mock.patch.object(hook, "_saw_executable", return_value=str(self.saw)), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(hook.install(), 0)
        return out.getvalue()

    def _run(self, shell: str, event: str) -> subprocess.CompletedProcess:
        for leftover in (self.home / "saw-args", self.ran):
            leftover.unlink(missing_ok=True)
        return subprocess.run([shell, str(self.hooks / event), *_ARGS], cwd=self.here, input=_GIVEN,
                              capture_output=True, env={**os.environ, "PATH": self.given_path}, timeout=60)

    def _saw_ran(self, event: str) -> bool:
        return (self.home / "saw-args").read_text().splitlines() == ["hook", "run", event, *_ARGS]


class TestAProgramOutsidePathsAbsoluteFoldersNeverRuns(_InstalledHooks):
    def test_a_freshly_installed_hook_reads_as_saws_and_in_place(self):
        self.assertEqual(hookscript.altered_hooks(), [])
        for event in hookscript.HOOKS:
            with self.subTest(event=event):
                self.assertEqual(hookscript.verdict(self.hooks / event), hookscript.PRISTINE)

    def test_a_program_in_the_folder_or_a_relative_path_folder_never_runs_and_the_hook_still_works(self):
        self.assertIn("/bin/sh", _SHELLS)
        for shell in _SHELLS:
            for event in hookscript.HOOKS:
                with self.subTest(shell=shell, event=event):
                    done = self._run(shell, event)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertFalse(self.ran.exists(), self.ran.read_text() if self.ran.exists() else "")
                    self.assertTrue(self._saw_ran(event))

    def test_your_own_hook_runs_with_the_path_git_gave_the_hook(self):
        for event in hookscript.HOOKS:
            _executable(self.hooks / f"{event}.local",
                        f'#!/bin/sh\nprintf "%s" "$PATH" > "{self.home}/{event}-path"\nexit 0\n')
        for shell in _SHELLS:
            for event in hookscript.HOOKS:
                with self.subTest(shell=shell, event=event):
                    done = self._run(shell, event)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertEqual((self.home / f"{event}-path").read_text(), self.given_path)
                    self.assertFalse(self.ran.exists())
                    self.assertTrue(self._saw_ran(event))


class TestAHookThePreviousSawInstalledIsBroughtUpToDate(_InstalledHooks):
    def test_it_reads_as_saws_and_out_of_date_and_install_replaces_it_quietly(self):
        shipped = json.loads(_SHIPPED.read_text())
        shipped_command = f"{shipped['saw']} hook run --config {shlex.quote(shipped['config'])}"
        for event in hookscript.HOOKS:
            previous = shipped["oldest_first"][event][-1].replace(shipped_command, f"{shlex.quote(str(self.saw))} hook run")
            _executable(self.hooks / event, previous)
            with self.subTest(event=event):
                self.assertEqual(hookscript.verdict(self.hooks / event), hookscript.OUTDATED)
        self.assertEqual(hookscript.altered_hooks(), [])
        said = self._install()
        self.assertNotIn("had been changed", said)
        self.assertNotIn("was not saw's", said)
        for event in hookscript.HOOKS:
            self.assertEqual(hookscript.verdict(self.hooks / event), hookscript.PRISTINE)
        kept = hookscript.set_aside_dir()
        self.assertFalse(kept.exists() and any(kept.iterdir()))


if __name__ == "__main__":
    import unittest
    unittest.main()
