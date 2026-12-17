"""The Rust saw prints the watcher's reminder exactly as main does, before the same commands.

Each side runs in user and mount namespaces of its own, with an account database naming a prepared
home and the real home mounted read-only.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.support.isolation import REAL_HOME
from tests.support.rust_probe import REPO_ROOT, built_program
from tests.support.scan_report_runs import CASE_VARIABLES

EPOCH = "0123456789abcdef"
LONG_AGO = 1_000_000_000
REAL_STATE = REAL_HOME / ".local" / "state" / "saw"
_PRIVATE_ACCOUNT_DATABASE = ('mount --bind "$1" /etc/passwd && mount --bind "$2" "$2" && mount -o remount,bind,ro "$2" && '
                             'shift 2 && exec unshare --user --map-user="$SAW_TEST_UID" --map-group="$SAW_TEST_GID" "$@"')
COMMANDS = (["db", "status", "--cache-dir", "cache"], ["sec", "db", "status", "--cache-dir", "cache"],
            ["harden", "--bogus"], ["-h"], ["watch", "-h"], ["watch", "status"])


def _with_account_home(passwd: Path, home: Path) -> list[str]:
    """Write an account database naming `home` as this account's home, and give the command prefix
    that runs a program under it, as this account, in namespaces of its own."""
    import pwd
    entry = list(pwd.getpwuid(os.getuid()))
    real = Path("/etc/passwd").read_text()
    mine = ":".join(str(field) for field in [*entry[:5], home, entry[6]])
    passwd.write_text("".join(line + "\n" for line in real.splitlines() if line.split(":")[2:3] != [str(os.getuid())]) + mine + "\n")
    return ["unshare", "--user", "--map-root-user", "--mount", "sh", "-c", _PRIVATE_ACCOUNT_DATABASE, "sh", str(passwd), str(REAL_HOME)]


def _private_account_database_works() -> bool:
    """Tell whether a program can be run here under an account database of its own."""
    if not shutil.which("unshare") or not hasattr(os, "getuid"):
        return False
    with tempfile.TemporaryDirectory() as scratch:
        prefix = _with_account_home(Path(scratch) / "passwd", Path(scratch))
        ran = subprocess.run([*prefix, sys.executable, "-c", "import os, pwd; print(pwd.getpwuid(os.getuid()).pw_dir)"],
                             capture_output=True, text=True,
                             env={name: value for name, value in os.environ.items()
                                  if name not in CASE_VARIABLES and not _names_another_home(name)} | _home_variables(Path(scratch)))
        return ran.returncode == 0 and ran.stdout.strip() == scratch


def _names_another_home(name: str) -> bool:
    """Tell whether a variable names an account, a home or a state folder the run must not inherit."""
    return name.startswith(("XDG_", "SUDO_", "DOAS_", "SAW_")) or name in ("HOME", "USER", "LOGNAME")


def _home_variables(home: Path) -> dict:
    """Give the variables that point a run at the prepared home, as this account."""
    return {"HOME": str(home), "NO_COLOR": "1", "SAW_TEST_UID": str(os.getuid()), "SAW_TEST_GID": str(os.getgid())}


def _real_state() -> dict:
    """Read every file under the real home's saw state folder, but those a watcher running on this
    machine keeps rewriting: its bytes and when it changed."""
    if not REAL_STATE.is_dir():
        return {}
    kept_by_the_running_watcher = {REAL_STATE / "watch-events.json", REAL_STATE / "live-code.json", REAL_STATE / "captured"}
    return {str(path): (path.read_bytes(), path.stat().st_mtime_ns)
            for path in sorted(REAL_STATE.rglob("*"))
            if path.is_file() and not path.is_symlink() and os.access(path, os.R_OK)
            and not kept_by_the_running_watcher.intersection([path, *path.parents])}


def _record(fields: dict):
    return lambda shared: (shared / "watch-events.json").write_text(json.dumps(fields))


def _placed(when: float):
    def place(shared: Path) -> None:
        (shared / "watch-install.json").write_text(json.dumps({"argv": ["saw"]}))
        os.utime(shared / "watch-install.json", (when, when))
    return place


def _unreadable_record(shared: Path) -> None:
    (shared / "watch-events.json").write_text("{}")
    (shared / "watch-events.json").chmod(0)


def _record_as_a_folder(shared: Path) -> None:
    (shared / "watch-events.json").mkdir()


def _acknowledged(returns: int):
    return lambda shared: (shared / "watch-acknowledged.json").write_text(json.dumps({"epoch": EPOCH, "through": returns}))


CAME_BACK = {"epoch": EPOCH, "returns_seen": 2, "unacknowledged": 1765000000.5, "pending": {"came-back": True}}
CASES = {
    "no watcher": [],
    "nothing open": [_record({"epoch": EPOCH, "returns_seen": 0})],
    "code came back": [_record(CAME_BACK)],
    "code could not be stopped": [_record({"not_stopped": 1765000001.0})],
    "code came back and could not be stopped, watcher stalled": [
        _record({**CAME_BACK, "not_stopped": 1765000001.0, "undelivered": 3}), _placed(LONG_AGO)],
    "came back, acknowledged": [_record(CAME_BACK), _acknowledged(2)],
    "came back again since the acknowledgement": [_record(CAME_BACK), _acknowledged(1)],
    "placed just now, no pass yet": [_placed(0)],
    "placed long ago, no pass": [_placed(LONG_AGO)],
    "a pass long ago, not placed": [_record({"epoch": EPOCH, "last_good": LONG_AGO})],
    "only notifications not shown": [_record({"undelivered": 2, "last_good": 0}), _placed(0)],
    "an unreadable record, placed long ago": [_unreadable_record, _placed(LONG_AGO)],
    "an unreadable record, not placed": [_unreadable_record],
    "the record a folder, placed long ago": [_record_as_a_folder, _placed(LONG_AGO)],
    "a record that is not JSON": [lambda shared: (shared / "watch-events.json").write_text("{not json"), _placed(LONG_AGO)],
}


@unittest.skipUnless(_private_account_database_works(), "needs user and mount namespaces")
class WatcherReminderMatchesMain(unittest.TestCase):
    """Main and the Rust say the same reminder, before the same commands, on prepared homes."""

    @classmethod
    def setUpClass(cls):
        cls.saw = built_program("saw-cli", "saw")
        cls.real_before = _real_state()

    @classmethod
    def tearDownClass(cls):
        after = _real_state()
        changed = sorted(path for path in {*after, *cls.real_before} if after.get(path) != cls.real_before.get(path))
        assert not changed, f"the real home's saw state changed: {changed}"

    def _side(self, program: list, argv: list, steps: list) -> dict:
        with tempfile.TemporaryDirectory() as scratch:
            home = Path(scratch) / "home"
            shared = home / ".local" / "state" / "saw"
            shared.mkdir(parents=True)
            (home / "cache").mkdir()
            for step in steps:
                step(shared)
            prefix = _with_account_home(Path(scratch) / "passwd", home)
            environment = {name: value for name, value in os.environ.items() if name not in CASE_VARIABLES and not _names_another_home(name)} \
                | _home_variables(home) | {"PYTHONPATH": f"{REPO_ROOT / 'src'}{os.pathsep}{REPO_ROOT}"}
            done = subprocess.run([*prefix, *program, *argv], capture_output=True, text=True, cwd=home, env=environment)
            for path in shared.rglob("*"):
                path.chmod(0o700)
            return {"stdout": done.stdout, "stderr": done.stderr, "status": done.returncode}

    def test_each_record_before_each_command(self):
        said = set()
        for name, steps in CASES.items():
            for argv in COMMANDS:
                with self.subTest(name, argv=argv):
                    main = self._side([sys.executable, "-m", "stayawake"], argv, steps)
                    rust = self._side([str(self.saw)], argv, steps)
                    self.assertEqual(rust, main)
                    said.add(main["stderr"].split("\n")[0] if main["stderr"].startswith("saw: ") else "")
        self.assertGreaterEqual(len(said), 5, said)

    def test_saw_watch_itself_says_no_reminder(self):
        steps = [_record(CAME_BACK), _placed(LONG_AGO)]
        for side in ([sys.executable, "-m", "stayawake"], [str(self.saw)]):
            with self.subTest(side[0]):
                self.assertNotIn("Code stopped here before came back", self._side(side, ["watch", "status"], steps)["stderr"])


if __name__ == "__main__":
    unittest.main()
