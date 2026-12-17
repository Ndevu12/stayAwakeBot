"""Prepares a home, runs main's hold_aside and remove_kit on it, prepares it again and runs the Rust's,
then compares the answers, the commands asked and the home each left."""
import contextlib
import datetime
import json
import os
import re
import shutil
import stat
import subprocess
import types
from pathlib import Path
from unittest import mock

from stayawake.bots.security.harden import hold_aside, remove_kit
from stayawake.utils import hostdenial
from tests.support.harden_homes import HardenHomeCase
from tests.support.rust_probe import built_example

NOW = datetime.datetime(2026, 12, 16, 10, 20, 30, 123456, tzinfo=datetime.timezone.utc)
NOW_MICROSECONDS = int(NOW.timestamp()) * 1_000_000 + NOW.microsecond
STAMP = "20261216T102030Z"
_OWN_TIMES = re.compile(rb'"(changed|created)": "\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{6})?\+00:00"')


HOLD_RECORD = ".local/state/saw/held-aside.json"
_HOLD_RECORD_AND_ITS_FOLDERS = {HOLD_RECORD, ".local/state/saw", ".local/state"}


def home_tree(home: Path) -> dict:
    """Read every entry under a home but the Rust's own hold record: its kind, mode and bytes or target,
    a pipe never opened."""
    found = {}
    for folder, names, files in os.walk(home):
        for name in names + files:
            path = Path(folder) / name
            if str(path.relative_to(home)) in _HOLD_RECORD_AND_ITS_FOLDERS:
                continue
            state = path.lstat()
            key = os.fsencode(path.relative_to(home)).hex()
            mode = oct(stat.S_IMODE(state.st_mode))
            if stat.S_ISLNK(state.st_mode):
                found[key] = ["link", os.fsencode(os.readlink(path)).hex()]
            elif stat.S_ISDIR(state.st_mode):
                found[key] = ["folder", mode]
            elif stat.S_ISREG(state.st_mode):
                content = path.read_bytes()
                if "captured" in str(path):
                    content = _OWN_TIMES.sub(rb'"\1": "<the kit\'s own time>"', content)
                found[key] = ["file", content.hex(), mode]
            else:
                found[key] = ["other", stat.S_IFMT(state.st_mode), mode]
    return found


def _literal(path) -> str | None:
    return None if path is None else json.dumps(str(path))


def _hex(path: Path) -> str:
    return os.fsencode(path).hex()


def _swap(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink()
    path.mkdir()


class HostDenialActsCase(HardenHomeCase):
    """Each test prepares its home in a sandbox of its own, once for each side."""

    @classmethod
    def setUpClass(cls):
        cls.acts_probe = built_example("saw-cli", "host_denial_acts_probe")

    def wipe(self):
        for child in self.home.iterdir():
            if child.is_dir() and not child.is_symlink():
                for folder, _names, _files in os.walk(child):
                    os.chmod(folder, 0o700)
                shutil.rmtree(child)
            else:
                child.unlink()

    def main_step(self, step: dict):
        path = Path(os.fsdecode(bytes.fromhex(step["path"])))
        if step["op"] in ("move", "move_and_back"):
            held = hold_aside.hold(path)
            if held is None:
                return "not-held"
            try:
                if step.get("swap"):
                    _swap(path)
                moved = hold_aside.move_aside(path, held, now=NOW)
                back = (hold_aside.put_back_this(path, moved.held, held.seen)
                        if moved.held is not None and step["op"] == "move_and_back" else None)
            finally:
                held.close()
            return [_literal(moved.held), moved.mismatch, back]
        if step["op"] == "arrive":
            try:
                path.mkdir()
            except OSError:
                return False
            return True
        if step["op"] == "put_back":
            def keeps_aside(_held):
                if step["keeps"] == "error":
                    raise OSError("cannot tell")
                return step["keeps"] == "yes"
            return hold_aside.put_back(path, keeps_aside)
        named_for = step.get("named_for")
        try:
            done = remove_kit.remove(path, Path(os.fsdecode(bytes.fromhex(step["capture"]))), now=NOW,
                                     named_for=None if named_for is None else Path(os.fsdecode(bytes.fromhex(named_for))))
        except Exception:  # noqa: BLE001 - a stopped pass is an answer both sides give
            return {"stopped": True}
        return [done.removed, _literal(done.left), done.mismatch, False]

    def main_side(self, steps: list, privileged, script) -> dict:
        asked, answers = [], list(script or [])

        def run(argv, **_kwargs):
            asked.append([str(part) for part in argv])
            code, stdout = answers.pop(0) if answers else (None, "")
            return types.SimpleNamespace(returncode=code, stdout=stdout)
        with contextlib.ExitStack() as patches:
            patches.enter_context(mock.patch.dict(os.environ, self.environment, clear=True))
            if privileged is not None:
                patches.enter_context(mock.patch.object(hostdenial, "privileged", return_value=privileged))
                patches.enter_context(mock.patch.object(hostdenial.subprocess, "run", side_effect=run))
            done = [self.main_step(step) for step in steps]
        return {"steps": done, "asked": asked}

    def rust_side(self, steps: list, privileged, script) -> dict:
        request = {"env": self.environment, "now": NOW_MICROSECONDS, "privileged": privileged, "answers": script or [],
                   "steps": steps}
        printed = subprocess.run([str(self.acts_probe)], input=json.dumps(request), capture_output=True, text=True,
                                 check=True).stdout
        return json.loads(printed)

    def sides(self, prepare, steps: list, privileged=None, script=None) -> dict:
        """Prepare the home and run main's steps, then prepare it again and run the Rust's. Returns each
        side's answer beside the home it left."""
        sides = {}
        for side, run in (("main", self.main_side), ("rust", self.rust_side)):
            self.wipe()
            prepare(self.home)
            answer = run(steps, privileged, script)
            sides[side] = (answer, home_tree(self.home))
        return sides

    def assert_same(self, prepare, steps: list, privileged=None, script=None) -> dict:
        """Run both sides on the same prepared home and require the same answers and homes. Returns
        main's answer."""
        sides = self.sides(prepare, steps, privileged, script)
        self.assertEqual(sides["rust"][0], sides["main"][0])
        self.assertEqual(sides["rust"][1], sides["main"][1])
        return sides["main"][0]

    def step(self, op: str, relative, **more) -> dict:
        return {"op": op, "path": _hex(self.home / os.fsdecode(relative)), **more}
