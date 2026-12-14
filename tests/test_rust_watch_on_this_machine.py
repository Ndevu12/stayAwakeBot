"""saw-platform reads `saw watch`'s own files, and saw-domains settles and judges them for the audit's
self-check, exactly as main's schedule, watchrecord, watchack and watchstate modules do, on the same
files. The service manager answers from a table on both sides. Fixtures that need a named pipe, a link
or file modes run only off Windows, and the mode fixture is skipped as root, who reads every file."""
import json
import os
import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import schedule, watchack, watchrecord, watchstate
from stayawake.bots.security.hygiene import watching
from tests.support.older_pythons import links_told_as_python_3_14
from tests.support.rust_probe import ProbeCase

OFF_WINDOWS = os.name != "nt"
NOW = 1_700_000_000.25
OWN_PROGRAM = ["/usr/bin/python3", "-E", "-P", "-m", "stayawake"]
PLACED_PROGRAM = ["/opt/saw/bin/saw", "--quiet"]
MANAGER = "/usr/bin/systemctl"

RECORDS = {
    "full": {"last_good": NOW - 30, "unacknowledged": 5, "not_stopped": 100, "saved": 1.5, "undelivered": 7,
             "urgent_at": 8, "backoff_until": 9, "watching_since": 10, "failures": 2, "returns_seen": 3, "backoff": 1,
             "window_reopened": True, "epoch": "abc", "daily_for": "2026-12-14-and-a-long-tail",
             "since": {"returned": 2, "left": 1}, "told": {"came-back": 3.5}, "pending": {"came-back": True, "other": True},
             "ignored": 1},
    "wrong types": {"last_good": True, "unacknowledged": "5", "failures": -1, "returns_seen": 10 ** 9 + 1, "backoff": 1.0,
                    "window_reopened": 1, "epoch": "ABC", "daily_for": 7, "since": {"Bad": 1, "a" * 33: 1, "ok-kind": True,
                                                                                    "fine": 0, "9x": 1},
                    "told": {"x": "y", "y": None}, "pending": {"a": 1, "b": True}},
    "numbers at the edges": {"last_good": 10 ** 300, "unacknowledged": 10 ** 400, "saved": -0.0, "failures": 0,
                             "returns_seen": 10 ** 9, "epoch": "0" * 32},
    "epoch too long": {"epoch": "a" * 33, "since": {f"k{chr(97 + n % 26)}{n}": n for n in range(40)}},
    "unsettled": {"epoch": "abc", "returns_seen": 3, "unacknowledged": 5, "not_stopped": 100, "last_good": NOW - 700,
                  "pending": {"came-back": True, "not-stopped": True, "other": True}, "undelivered": 1},
    "other epoch": {"epoch": "abd", "returns_seen": 3, "unacknowledged": 5, "not_stopped": 100},
    "returns moved on": {"epoch": "abc", "returns_seen": 4, "unacknowledged": 5, "not_stopped": 100.0, "last_good": NOW},
    "streak as a float": {"epoch": "abc", "not_stopped": 100.0, "last_good": NOW - 600},
    "nothing open": {"epoch": "abc", "last_good": NOW + 1},
}
RAW_RECORDS = {
    "not JSON": b"{last_good",
    "a list": b"[1, 2]",
    "with a BOM": b"\xef\xbb\xbf{\"epoch\": \"abc\"}",
    "not UTF-8": b"{\"epoch\": \"ab\xff\"}",
    "non-finite": b'{"last_good": NaN, "saved": Infinity, "urgent_at": 1e400, "told": {"x": -Infinity, "y": 2}}',
    "duplicate keys": b'{"epoch": "abc", "returns_seen": 1, "epoch": "def", "returns_seen": 2}',
    "surrogate day": b'{"daily_for": "\\udcff-day-and-more-than-sixteen", "epoch": "\\udcff"}',
    "too large": b'{"epoch": "abc", "pad": "' + b"x" * (64 << 10) + b'"}',
    "at the limit": b'{"epoch": "abc", "pad": "' + b"x" * ((64 << 10) - 27) + b'"}',
}
ACKNOWLEDGEMENTS = {
    "matching": {"epoch": "abc", "through": 3, "not_stopped": 100},
    "streak as a float": {"epoch": "abc", "through": 3, "not_stopped": 100.0},
    "no streak": {"epoch": "abc", "through": 3, "not_stopped": "x"},
    "bad count": {"epoch": "abc", "through": -1},
    "bool count": {"epoch": "abc", "through": True},
    "bad epoch": {"epoch": "ABC", "through": 3},
    "a list": [1],
}


def _main_issues(issues):
    return {"issues": json.dumps([issue.to_dict() for issue in issues])}


class _Ran:
    def __init__(self, code):
        self.returncode = code


def _table_run(answers, asked):
    """Stand in for subprocess.run with a table of exit codes keyed by the command's words, recording
    each command."""
    def run(argv, **_kwargs):
        asked.append(list(argv))
        code = answers.get(" ".join(argv))
        if not isinstance(code, int):
            raise OSError("could not start")
        return _Ran(code)
    return run


@unittest.skipUnless(shutil.which("cargo"), "needs cargo")
class WatchOnThisMachineMatchesMain(ProbeCase):
    package = "saw-domains"
    example = "watch_on_this_machine_probe"

    def _write(self, name, content):
        path = self.work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else json.dumps(content).encode())
        return path

    def _records(self):
        paths = {name: self._write(f"records/{name}.json", data) for name, data in RECORDS.items()}
        paths.update({name: self._write(f"records/{name}.raw", raw) for name, raw in RAW_RECORDS.items()})
        paths["missing"] = self.work / "records" / "missing.json"
        paths["a folder"] = self.work / "records" / "folder"
        paths["a folder"].mkdir()
        if OFF_WINDOWS:
            paths["a link"] = self.work / "records" / "link.json"
            paths["a link"].symlink_to(paths["full"])
            paths["a pipe"] = self.work / "records" / "pipe"
            os.mkfifo(paths["a pipe"])
        return paths

    def test_records_read_as_main_reads_them(self):
        paths = self._records()
        expected = [{"record": json.dumps(watchrecord.load(path))} for path in paths.values()]
        got = self.probe([{"ask": "load", "path": str(path)} for path in paths.values()])
        for name, want, answer in zip(paths, expected, got):
            with self.subTest(name):
                self.assertEqual(answer, want)

    def test_acknowledgements_read_as_main_reads_them(self):
        paths = {name: self._write(f"acks/{name}.json", data) for name, data in ACKNOWLEDGEMENTS.items()}
        paths["missing"] = self.work / "acks" / "missing.json"
        expected = []
        for path in paths.values():
            counted = watchack.load_acknowledgement(path)
            expected.append(None if counted is None else
                            [counted.epoch, counted.returns, None if counted.not_stopped is None else json.dumps(counted.not_stopped)])
        got = self.probe([{"ask": "acknowledgement", "path": str(path)} for path in paths.values()])
        for name, want, answer in zip(paths, expected, got):
            with self.subTest(name):
                self.assertEqual(answer, want)

    def test_records_settle_and_stay_open_as_main_says(self):
        records = self._records()
        acks = {name: self._write(f"acks/{name}.json", data) for name, data in ACKNOWLEDGEMENTS.items()}
        acks["missing"] = self.work / "acks" / "missing.json"
        moments = [(NOW, True, None), (NOW, False, None), (NOW, True, NOW - 600), (NOW, True, NOW - 600.5),
                   (NOW, True, NOW + 1), (NOW + 10 ** 6, True, NOW)]
        requests, expected, names = [], [], []
        for record_name, record in records.items():
            for ack_name, ack in acks.items():
                for now, placed, since in moments:
                    kept = watchack.settled(watchrecord.load(record), watchack.load_acknowledgement(ack))
                    open_ = [m.kind for m in watchstate.still_open(kept, now=now, placed=placed, placed_since=since)]
                    expected.append({"settled": json.dumps(kept), "open": open_,
                                     "stale": watchstate.stale(kept, now, since)})
                    requests.append({"ask": "settled", "record": str(record), "acknowledgement": str(ack), "now": now,
                                     "placed": placed, "placed_since": since})
                    names.append((record_name, ack_name, now, placed, since))
        for name, want, answer in zip(names, expected, self.probe(requests)):
            with self.subTest(name):
                self.assertEqual(answer, want)

    def test_item_text_matches_main(self):
        argvs = [OWN_PROGRAM, ["C:\\Program Files\\saw\\saw.exe", "a&b", "<x>", 'say "hi"', "", "tab\there"], ["/s\u00e9/saw"]]
        expected = [[schedule._unit(argv), schedule._task(argv), schedule._plist(argv)] for argv in argvs]
        self.assertEqual(self.probe([{"ask": "item_text", "argv": argv} for argv in argvs]), expected)

    def _schedules(self):
        """Each case: the install record's content, or None, and the item's content, or None."""
        placed = {"version": 1, "argv": PLACED_PROGRAM}
        own = schedule.content(OWN_PROGRAM).encode()
        cases = {
            "nothing placed": (None, None),
            "placed by the record": (placed, schedule.content(PLACED_PROGRAM).encode()),
            "placed by saw's own command": (None, own),
            "record without the item": (placed, None),
            "item changed": (placed, schedule.content(PLACED_PROGRAM).encode() + b"#"),
            "item not UTF-8": (None, own + b"\xff"),
            "item too large": (None, own + b"x" * (256 << 10)),
            "record words not text": ({"argv": ["/opt/saw", 1]}, own),
            "record with no words": ({"argv": []}, own),
            "record a list": (["/opt/saw"], own),
            "record not JSON": (b"{", own),
            "record word with a surrogate": (b'{"argv": ["/opt/\\udcff"]}', own),
        }
        return cases

    def _schedule_files(self, name, record, item):
        folder = self.work / "schedules" / name.replace(" ", "-")
        folder.mkdir(parents=True)
        install, unit = folder / "watch-install.json", folder / "saw-watch.service"
        if record is not None:
            install.write_bytes(record if isinstance(record, bytes) else json.dumps(record).encode())
        if item is not None:
            unit.write_bytes(item)
        return install, unit

    def _main_schedule(self, install, unit):
        with mock.patch.object(schedule, "program", return_value=OWN_PROGRAM), links_told_as_python_3_14():
            recorded = schedule.recorded(install)
            return {"placed": schedule.was_placed(install), "placed_since": schedule.placed_since(install),
                    "recorded": None if recorded is None else json.dumps(recorded),
                    "verdict": schedule.verdict(unit, None, install)}

    @unittest.skipUnless(sys.platform.startswith("linux"), "compares the item Linux places")
    def test_schedule_reads_as_main_reads_it(self):
        files = {name: self._schedule_files(name, *case) for name, case in self._schedules().items()}
        folder = self.work / "schedules" / "special"
        folder.mkdir(parents=True)
        own = schedule.content(OWN_PROGRAM).encode()
        (folder / "real.service").write_bytes(own)
        (folder / "linked.service").symlink_to(folder / "real.service")
        (folder / "linked.json").symlink_to(self._schedule_files("target", {"argv": PLACED_PROGRAM}, None)[0])
        os.mkfifo(folder / "pipe.service")
        (folder / "folder.service").mkdir()
        files["item a link"] = (folder / "missing.json", folder / "linked.service")
        files["record a link"] = (folder / "linked.json", folder / "real.service")
        files["item a pipe"] = (folder / "missing.json", folder / "pipe.service")
        files["item a folder"] = (folder / "missing.json", folder / "folder.service")
        if os.geteuid() != 0:
            shut = folder / "shut"
            shut.mkdir()
            (shut / "saw-watch.service").write_bytes(own)
            (shut / "watch-install.json").write_text("{}")
            shut.chmod(0)
            self.addCleanup(shut.chmod, 0o700)
            files["behind a folder that cannot be searched"] = (shut / "watch-install.json", shut / "saw-watch.service")
        expected = [self._main_schedule(install, unit) for install, unit in files.values()]
        got = self.probe([{"ask": "schedule", "install_record": str(install), "item": str(unit), "own_program": OWN_PROGRAM}
                          for install, unit in files.values()])
        for name, want, answer in zip(files, expected, got):
            with self.subTest(name):
                self.assertEqual(answer, want)

    @unittest.skipUnless(sys.platform.startswith("linux"), "compares the command Linux's service manager is asked")
    def test_running_asks_as_main_asks(self):
        command = f"{MANAGER} --user is-active --quiet saw-watch.service"
        tables = [{command: 0}, {command: 3}, {}]
        expected = []
        for answers in tables:
            asked = []
            running = schedule._running(run=_table_run(answers, asked), binary=MANAGER)
            expected.append({"running": running, "asked": asked})
        got = self.probe([{"ask": "running", "manager": MANAGER, "account": os.getuid(), "answers": answers} for answers in tables])
        self.assertEqual(got, expected)

    def test_paths_match_main(self):
        env = {name: value for name, value in os.environ.items()
               if name not in ("HOME", "XDG_STATE_HOME", "SUDO_UID", "SUDO_USER", "PKEXEC_UID", "DOAS_USER")}
        env.update(HOME=str(self.work / "home"), XDG_STATE_HOME=str(self.work / "state"))
        with mock.patch.dict(os.environ, env, clear=True):
            expected = [str(watchrecord.record_path()), str(watchack.acknowledgement_path()), str(schedule.record_path()),
                        str(schedule.item_path())]
            account_home = watchrecord._home_of_this_account()
        self.assertEqual(self.probe([{"ask": "paths", "env": env, "account_home": str(account_home)}]), [expected])

    @unittest.skipUnless(sys.platform.startswith("linux"), "compares the item Linux places")
    def test_self_check_matches_main(self):
        records = {name: self._write(f"records/{name}.json", data) for name, data in RECORDS.items()}
        records["missing"] = self.work / "records" / "missing.json"
        acks = {"matching": self._write("acks/matching.json", ACKNOWLEDGEMENTS["matching"]),
                "missing": self.work / "acks" / "missing.json"}
        schedules = {name: self._schedule_files(name, *self._schedules()[name])
                     for name in ("nothing placed", "placed by the record", "item changed", "record without the item")}
        command = f"{MANAGER} --user is-active --quiet saw-watch.service"
        requests, expected, names = [], [], []
        for schedule_name, (install, unit) in schedules.items():
            for record_name, record in records.items():
                for ack_name, ack in acks.items():
                    for answers in ({command: 0}, {command: 3}):
                        asked = []
                        with mock.patch.object(schedule, "program", return_value=OWN_PROGRAM):
                            issues = watching.check_self_check(
                                placed=lambda: schedule.was_placed(install),
                                verdict=lambda: schedule.verdict(unit, None, install),
                                running=lambda: schedule._running(run=_table_run(answers, asked), binary=MANAGER),
                                supported=schedule.supported, record=lambda: watchrecord.load(record),
                                clock=lambda: NOW, placed_since=lambda: schedule.placed_since(install),
                                acknowledged=lambda: watchack.load_acknowledgement(ack))
                        expected.append(_main_issues(issues))
                        requests.append({"ask": "self_check", "install_record": str(install), "item": str(unit),
                                         "own_program": OWN_PROGRAM, "manager": MANAGER, "account": os.getuid(),
                                         "answers": answers, "record": str(record), "acknowledgement": str(ack),
                                         "now": NOW})
                        names.append((schedule_name, record_name, ack_name, answers[command]))
        for name, want, answer in zip(names, expected, self.probe(requests)):
            with self.subTest(name):
                self.assertEqual(answer, want)


if __name__ == "__main__":
    unittest.main()
