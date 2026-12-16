"""`saw watch`, `saw watch stop` and `saw watch status` in the Rust say what main's say, give the
service manager the same commands and leave the same item and record, in prepared homes of their own.
The service manager and the notifier are stand-ins: nothing is installed on this machine."""
import argparse
import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import schedule, watchrecord
from stayawake.cli.commands import watch as watch_command
from stayawake.utils import notify
from tests.support.harden_homes import tree_of
from tests.support.isolation import environment_for
from tests.support.rust_probe import built_example

PROGRAM = ["/opt/saw/bin/saw"]
STATE = ".local/state/saw"


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix" and schedule._linux(), "needs cargo on Linux")
class WatchInPlaceMatchesMain(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.probe_program = built_example("saw-cli", "watch_place_probe")

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="watch-in-place-")).resolve()
        self.addCleanup(shutil.rmtree, self.root, True)

    def home(self, side: str, files: dict) -> Path:
        home = self.root / side / "home"
        shutil.rmtree(home.parent, True)
        home.mkdir(parents=True)
        for relative, content in files.items():
            path = home / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if content == "folder":
                path.mkdir()
            else:
                path.write_text(content if isinstance(content, str) else json.dumps(content))
        return home

    def main_side(self, home: Path, request: dict) -> dict:
        calls = []

        def run(argv, **_given):
            calls.append(list(argv))
            verb = next((word for word in argv[1:] if not word.startswith("-")), "")
            return subprocess.CompletedProcess(argv, request.get("manager", {}).get(verb, 0), b"", b"")

        class Notifier:
            def send(self, title, body, *, urgent=False, replaces=0):
                return notify.Delivery(request.get("notifier", notify.SENT))

        printed = io.StringIO()
        ask = request["ask"]
        given = argparse.Namespace(no_stream=True, force_stream=False, json=ask == "status-json")
        with mock.patch.dict(os.environ, environment_for(home), clear=True), \
                mock.patch.object(schedule, "program", lambda: request.get("program", PROGRAM)), \
                mock.patch.object(schedule, "_activator", lambda: "/usr/bin/systemctl"), \
                mock.patch.object(schedule.subprocess, "run", run), \
                mock.patch.object(watch_command, "notifier_for_this_machine", lambda: Notifier()), \
                mock.patch.object(watchrecord, "shared_folder", lambda: home / STATE), \
                contextlib.redirect_stdout(printed):
            status = {"put": watch_command.run, "stop": watch_command.run_stop}.get(ask, watch_command.run_status)(given)
        return {"status": status, "printed": printed.getvalue(), "calls": calls}

    def rust_side(self, home: Path, request: dict) -> dict:
        given = {"program": PROGRAM, **request, "home": str(home), "now": time.time(),
                 "item": str(home / ".config/systemd/user/saw-watch.service"), "install_record": str(home / STATE / "watch-install.json"),
                 "record": str(home / STATE / "watch-events.json"), "acknowledgement": str(home / STATE / "watch-acknowledged.json")}
        printed = subprocess.run([str(self.probe_program)], input=json.dumps(given), capture_output=True, text=True, check=True,
                                 env={**os.environ}).stdout
        answer = json.loads(printed)
        return {**answer, "printed": answer["printed"] + "\n"}

    def assert_same(self, *requests: dict, files=None) -> list:
        homes = {side: self.home(side, files or {}) for side in ("main", "rust")}
        answers = []
        for request in requests:
            main, rust = self.main_side(homes["main"], request), self.rust_side(homes["rust"], request)
            self.assertEqual(rust, main)
            answers.append(main)
        self.assertEqual(tree_of(homes["rust"]), tree_of(homes["main"]))
        return answers

    def test_putting_it_in_place(self):
        for manager in ({}, {"daemon-reload": 1}, {"enable": 1}):
            for notifier in ("sent", "unconfirmed", "failed", "unavailable"):
                with self.subTest(manager=manager, notifier=notifier):
                    main, = self.assert_same({"ask": "put", "manager": manager, "notifier": notifier})
                    self.assertIn(["/usr/bin/systemctl", "--user", "daemon-reload"], main["calls"])
                    self.assertTrue(main["printed"].startswith("`saw watch`"))

    def test_putting_it_in_place_again(self):
        for manager in ({}, {"is-active": 3}, {"is-active": 3, "enable": 1}):
            with self.subTest(manager):
                self.assert_same({"ask": "put"}, {"ask": "put", "manager": manager}, {"ask": "status", "manager": manager})

    def test_an_item_that_is_not_saws(self):
        for content in ("[Unit]\nDescription=mine\n", "folder"):
            with self.subTest(content):
                self.assert_same({"ask": "status"}, {"ask": "put"}, {"ask": "stop"},
                                 files={".config/systemd/user/saw-watch.service": content})

    def test_a_program_that_a_restart_removes(self):
        self.assert_same({"ask": "put", "program": ["/tmp/saw"]}, {"ask": "status"})

    def test_taking_it_back(self):
        answers = self.assert_same({"ask": "stop"}, {"ask": "put"}, {"ask": "stop"}, {"ask": "stop"}, {"ask": "status"})
        self.assertEqual(answers[2]["printed"], "`saw watch` has been taken back.\n")

    def test_where_it_stands(self):
        now = time.time()
        records = {"none": None, "quiet": {"last_good": now - 30, "since": {"ended": 2, "unnamed": 1}},
                   "stale": {"last_good": now - 5000, "daily_for": "2026-12-15"},
                   "open": {"unacknowledged": now - 10, "not_stopped": now - 20, "undelivered": now, "last_good": now - 5,
                            "since": {"returned": 1, "left": 3, "not-read": 2, "pass-failed": 1, "not-remembered": 1}}}
        for name, record in records.items():
            for manager in ({}, {"is-active": 3}):
                with self.subTest(name=name, manager=manager):
                    files = {} if record is None else {f"{STATE}/watch-events.json": record}
                    self.assert_same({"ask": "put"}, {"ask": "status", "manager": manager},
                                     {"ask": "status-json", "manager": manager}, files=files)


if __name__ == "__main__":
    unittest.main()
