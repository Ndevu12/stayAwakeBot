"""Prepares a home folder for `saw harden`, runs main and the Rust on the same paths one after the
other, the home put back between them, and reads what each left behind."""
import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.support.isolation import environment_for
from tests.support.rust_probe import REPO_ROOT, built_example, built_program

EDITOR_STORAGE = ("User/globalStorage/state.vscdb", "User/workspaceStorage")


def tree_of(home: Path) -> dict:
    """Read every file, folder and link under a home, with its bytes, target or mode."""
    found = {}
    for folder, names, files in os.walk(home):
        for name in names + files:
            path = Path(folder) / name
            state = path.lstat()
            key = str(path.relative_to(home))
            if path.is_symlink():
                found[key] = ["link", os.readlink(path)]
            elif path.is_dir():
                found[key] = ["folder", oct(state.st_mode & 0o7777)]
            else:
                found[key] = ["file", path.read_bytes().decode("utf-8", "surrogateescape"), oct(state.st_mode & 0o7777)]
    return found


class HardenHomeCase(unittest.TestCase):
    """Each test prepares its own home in a sandbox of its own, then runs both sides on it."""

    @classmethod
    def setUpClass(cls):
        cls.probe_program = built_example("saw-cli", "harden_probe")
        cls.saw = built_program("saw-cli", "saw")

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="harden-home-")).resolve()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.home = self.root / "home"
        self.home.mkdir()
        self.environment = {**environment_for(self.home), "PATH": os.environ.get("PATH", "")}

    def write(self, relative: str, content="", mode=0o644) -> Path:
        path = self.home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        path.chmod(mode)
        return path

    def editor(self, folder: str, settings, mode=0o644) -> Path:
        """Place an editor of the VS Code family with its settings. Returns the settings file."""
        self.write(f".config/{folder}/{EDITOR_STORAGE[0]}")
        (self.home / ".config" / folder / EDITOR_STORAGE[1]).mkdir(parents=True, exist_ok=True)
        return self.write(f".config/{folder}/User/settings.json", settings, mode)

    def record(self, document) -> Path:
        text = document if isinstance(document, (str, bytes)) else json.dumps(document)
        return self.write(".local/state/saw/editor-changes.json", text, 0o600)

    def probe(self, request: dict) -> dict:
        printed = subprocess.run([str(self.probe_program)], input=json.dumps(request), capture_output=True, text=True,
                                 check=True).stdout
        return json.loads(printed)

    def in_main(self, call):
        """Run a call of main's with the environment pointed at the home. Returns what it gives, or
        that it stopped."""
        with mock.patch.dict(os.environ, self.environment, clear=True):
            try:
                return call()
            except Exception:  # noqa: BLE001 - a stopped pass is an answer both sides give
                return {"stopped": True}

    def both(self, main_side, rust_side):
        """Run main on the prepared home, put the home back, run the Rust on it. Returns each side's
        answer beside the home it left."""
        prepared = self.root / "prepared"
        shutil.copytree(self.home, prepared, symlinks=True)
        main = (main_side(), tree_of(self.home))
        shutil.rmtree(self.home)
        shutil.copytree(prepared, self.home, symlinks=True)
        rust = (rust_side(), tree_of(self.home))
        return main, rust

    def assert_same(self, main_side, rust_side):
        main, rust = self.both(main_side, rust_side)
        self.assertEqual(rust[0], main[0])
        self.assertEqual(rust[1], main[1])
        return main

    def command(self, program: list, argv: list) -> dict:
        environment = {**os.environ, **self.environment, "PYTHONPATH": f"{REPO_ROOT / 'src'}{os.pathsep}{REPO_ROOT}"}
        run = subprocess.run([*program, *argv], capture_output=True, text=True, cwd=self.root, env=environment)
        return {"stdout": run.stdout, "stderr": run.stderr, "status": run.returncode}

    def assert_command_same(self, argv: list):
        """Run `saw` with the arguments on one home for main and the Rust, then compare the output,
        the exit status and the home each left."""
        return self.assert_same(lambda: self.command([sys.executable, "-m", "stayawake"], argv),
                                lambda: self.command([str(self.saw)], argv))


def stopped_or(answer):
    """Read a pass that stopped as one answer on both sides."""
    with contextlib.suppress(TypeError, AttributeError):
        if "stopped" in answer:
            return {"stopped": True}
    return answer
