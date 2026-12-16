"""One `saw watch` pass in the Rust says what main's says, makes the same calls to stop processes and
leaves the same record of what was seen running, on the same prepared homes and process tables.

Each side runs in a home of its own. Stopping is always a stand-in here: the calls are compared, and
no real process is signalled. Listed difference, failing closed like the audit's finder: a process whose program is
gone from disk or whose code cannot be graded is reported, where main stays quiet or fails the whole pass."""
import json
import resource
import time
import os
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from stayawake.bots.security import livecode, liveledger, watch
from stayawake.bots.security.harden import live
from stayawake.bots.security.watchevents import PASS_FAILED, SENTENCE_FOR
from stayawake.utils import exitcodes
from stayawake.utils.procsnap import Identity, Process, Snapshot
from tests.support import samples
from tests.support.harden_homes import tree_of
from tests.support.isolation import environment_for
from tests.support.rust_probe import built_example

NOW = 1_797_000_000_123_456
IDENTIFIED = samples.joined("glo", "bal['_V']='0';var t=1;")
OBFUSCATED = f"{samples.joined('ev', 'al')}(String.{samples.FROM_CHAR_CODE}(118,97,114,32,120))"
RECORD = ".local/state/saw/live-code.json"


def process(pid: int, code: str | None = None, ppid: int = 1, start: int = 100, argv=None) -> dict:
    return {"pid": pid, "argv": argv if argv is not None else (["node", "-e", code] if code else ["sleep", "60"]),
            "identity": {"pid": pid, "ppid": ppid, "uid": 501, "start_time": start, "zombie": False}}


def table(*processes: dict, supported: bool = True) -> dict:
    return {"processes": list(processes), "unreadable": 0, "supported": supported}


def snapshot_of(wired: dict) -> Snapshot:
    return Snapshot([Process(pid=item["pid"], argv=tuple(item["argv"]), identity=Identity(**item["identity"]))
                     for item in wired["processes"]], wired["unreadable"], wired["supported"])


def signed_record(entries: dict, last_pass: str = "2026-12-01T00:00:00+00:00") -> dict:
    return {"version": 2, "entries": entries, "last_pass": last_pass,
            "self_hash": liveledger._self_hash(entries, last_pass)}


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class WatchPassMatchesMain(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.probe_program = built_example("saw-cli", "watch_pass_probe")

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="watch-pass-")).resolve()
        self.addCleanup(shutil.rmtree, self.root, True)

    def home(self, side: str, record) -> Path:
        home = self.root / side / "home"
        home.mkdir(parents=True)
        if record is not None:
            path = home / RECORD
            path.parent.mkdir(parents=True)
            if record == "folder":
                path.mkdir()
            else:
                text = record if isinstance(record, (str, bytes)) else json.dumps(record)
                path.write_bytes(text if isinstance(text, bytes) else text.encode())
        return home

    def main_pass(self, home: Path, request: dict) -> dict:
        tables = [snapshot_of(wired) for wired in request["tables"]]
        looks, calls = [0], []
        moment = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=request["now"])

        def look():
            looks[0] += 1
            return tables[min(looks[0] - 1, len(tables) - 1)]

        def freeze(identity):
            calls.append(["freeze", identity.pid])
            return request.get("freeze", {}).get(str(identity.pid), "signalled")

        def end(identity):
            calls.append(["end", identity.pid])
            return "signalled"

        def ended(identity):
            calls.append(["has_ended", identity.pid])
            return request.get("ended", {}).get(str(identity.pid), True)

        def stop(**given):
            return live.end_live_code(**given, freeze=freeze, end=end, ended=ended,
                                      protected=lambda: set(request.get("protected", [])), person=lambda: None,
                                      capture=lambda held, where: live._capture(held, where, now=moment))

        gone = set(request.get("gone", []))
        with mock.patch.dict(os.environ, environment_for(home), clear=True), \
                mock.patch.object(livecode, "snapshot", look), \
                mock.patch.object(livecode, "program_is_gone", lambda pid: pid in gone):
            try:
                status, lines = watch.watch_once(stop=stop, look=look, now=moment)
            except Exception:  # noqa: BLE001 - the watch loop reads a pass that raised as one that failed
                status, lines = exitcodes.INCOMPLETE, SENTENCE_FOR[PASS_FAILED]
        return {"status": status, "lines": lines, "calls": calls, "looks": looks[0]}

    def rust_pass(self, home: Path, request: dict) -> dict:
        printed = subprocess.run([str(self.probe_program)], input=json.dumps({**request, "env": environment_for(home)}),
                                 capture_output=True, text=True, check=True, env={**os.environ, **environment_for(home)}).stdout
        return json.loads(printed)

    def assert_same(self, *requests: dict, record=None) -> list:
        """Run the passes in order on a home of main's and one of the Rust's, each prepared with the
        record, then compare every answer and the homes they leave."""
        for side in ("main", "rust"):
            shutil.rmtree(self.root / side, True)
        homes = {side: self.home(side, record) for side in ("main", "rust")}
        answers = []
        for request in requests:
            request = {"now": NOW, **request}
            main, rust = self.main_pass(homes["main"], request), self.rust_pass(homes["rust"], request)
            self.assertEqual(rust, main)
            answers.append(main)
        self.assertEqual(tree_of(homes["rust"]), tree_of(homes["main"]))
        return answers

    def test_a_table_that_cannot_be_read(self):
        main, = self.assert_same({"tables": [table(process(10, IDENTIFIED), supported=False)]})
        self.assertEqual(main["status"], exitcodes.INCOMPLETE)
        self.assert_same({"tables": [table()]})

    def test_nothing_running_that_should_not(self):
        main, = self.assert_same({"tables": [table(process(10), process(11, "console.log(1)"))]})
        self.assertEqual(main["lines"], SENTENCE_FOR["quiet"])

    def test_identified_code_is_stopped_and_read_back(self):
        main, = self.assert_same({"tables": [table(process(10, IDENTIFIED)), table(process(10, IDENTIFIED)), table(process(11))]})
        self.assertEqual(main["calls"], [["freeze", 10], ["end", 10], ["has_ended", 10]])
        self.assertEqual(main["lines"], SENTENCE_FOR["ended"])

    def test_code_that_does_not_end_is_reported_as_not_stopped(self):
        main, = self.assert_same({"tables": [table(process(10, IDENTIFIED))], "ended": {"10": False}})
        self.assertIn(SENTENCE_FOR["left"], main["lines"])
        self.assertEqual(main["status"], exitcodes.INCOMPLETE)

    def test_code_still_seen_after_its_end_was_confirmed_is_not_stopped(self):
        self.assert_same({"tables": [table(process(10, IDENTIFIED))]})

    def test_code_restarted_in_a_new_process_counts_as_stopped(self):
        self.assert_same({"tables": [table(process(10, IDENTIFIED)), table(process(10, IDENTIFIED)), table(process(11)),
                                     table(process(12, IDENTIFIED, start=900))]})

    def test_each_freeze_outcome(self):
        for outcome in ("needs-privilege", "refused", "already-gone", "recycled"):
            with self.subTest(outcome):
                self.assert_same({"tables": [table(process(10, IDENTIFIED))] * 2 + [table(process(11))], "freeze": {"10": outcome}})

    def test_unidentified_code_is_reported_and_never_touched(self):
        both = table(process(10, IDENTIFIED), process(11, OBFUSCATED))
        main, = self.assert_same({"tables": [both, both, table(process(11, OBFUSCATED))]})
        self.assertEqual(main["calls"], [["freeze", 10], ["end", 10], ["has_ended", 10]])
        self.assertIn(SENTENCE_FOR["unnamed"], main["lines"])
        self.assert_same({"tables": [table(process(11, OBFUSCATED))]})

    def test_a_protected_process_is_left(self):
        main, = self.assert_same({"tables": [table(process(10, IDENTIFIED))], "protected": [10]})
        self.assertIn(SENTENCE_FOR["left"], main["lines"])
        self.assertEqual(main["calls"], [])

    def test_children_are_ended_before_parents(self):
        family = table(process(10, IDENTIFIED), process(20, IDENTIFIED, ppid=10), process(30, IDENTIFIED, ppid=20))
        tables = [family, family, table(process(5))]
        main, = self.assert_same({"tables": tables})
        self.assertEqual([pid for call, pid in main["calls"] if call == "end"], [30, 20, 10])

    def test_code_that_comes_back_is_named(self):
        stopped = {"tables": [table(process(10, IDENTIFIED)), table(process(10, IDENTIFIED)), table(process(11))]}
        _first, second = self.assert_same(stopped, {**stopped, "now": NOW + 30_000_000})
        self.assertIn(SENTENCE_FOR["returned"], second["lines"])

    def test_code_missing_from_the_last_pass_is_named_when_it_returns(self):
        self.assert_same({"tables": [table(process(10, IDENTIFIED), process(11, OBFUSCATED))]},
                         {"tables": [table(process(12))], "now": NOW + 30_000_000},
                         {"tables": [table(process(13, IDENTIFIED)), table(process(14))], "now": NOW + 60_000_000})

    def test_each_kind_of_record(self):
        held = {"a": {"first": "2026-01-01T00:00:00+00:00", "last": "2026-12-01T00:00:00+00:00", "times": 3,
                      "identified": True, "ended": 1, "last_ended": "2026-12-01T00:00:00+00:00"}}
        odd = {"b": {"first": 123, "last": None, "times": "12", "identified": "yes", "ended": 1.9, "last_ended": [1, "é"]},
               "c": {"first": "x" * 100, "times": 10 ** 30, "ended": True, "identified": 0},
               "d": {"first": "\udc80é", "last": {"k": 1.5e300}, "times": " 7 ", "ended": "", "last_ended": "\ud800"}}
        records = {"absent": None, "signed": signed_record(held), "odd values": signed_record(odd),
                   "edited": {**signed_record(held), "last_pass": "2026-12-02T00:00:00+00:00"},
                   "version one": {"entries": held, "self_hash": liveledger._self_hash(held)},
                   "not json": "{not json", "a list": "[]", "no entries": "{}", "a row not a mapping": '{"entries": {"a": 1}}',
                   "a count that is not one": '{"entries": {"a": {"times": "x"}}}', "infinite": '{"entries": {"a": {"ended": Infinity}}}',
                   "not utf-8": b'{"entries": {"\xff": {}}}', "a folder": "folder", "a byte order mark": "﻿{}"}
        identified_fingerprint = livecode.fingerprint(IDENTIFIED)
        records["it was stopped before"] = signed_record({identified_fingerprint: held["a"]})
        for name, record in records.items():
            with self.subTest(name):
                both = table(process(10, IDENTIFIED), process(11, OBFUSCATED))
                self.assert_same({"tables": [both, both, table(process(12))]}, record=record)

    def test_a_program_gone_from_disk_with_no_arguments_is_reported_where_main_stays_quiet(self):
        request = {"now": NOW, "tables": [table(process(10, argv=[]))], "gone": [10]}
        self.assertEqual(self.main_pass(self.home("main", None), request)["lines"], SENTENCE_FOR["quiet"])
        self.assertEqual(self.rust_pass(self.home("rust", None), request)["lines"], SENTENCE_FOR["unnamed"])

    def test_a_table_unread_during_the_stop_leaves_the_pass_incomplete(self):
        unread = table(supported=False)
        for tables in ([table(process(10, IDENTIFIED)), unread], [table(process(10, IDENTIFIED))] * 3 + [unread]):
            with self.subTest(len(tables)):
                rust = self.rust_pass(self.home("rust", None), {"now": NOW, "tables": tables})
                shutil.rmtree(self.root / "rust")
                self.assertEqual(rust["status"], exitcodes.INCOMPLETE)
                self.assertNotIn(SENTENCE_FOR["quiet"], rust["lines"])
                self.assertIn(SENTENCE_FOR["not-read"], rust["lines"])

    def test_a_process_that_rewrites_its_arguments_is_still_the_judged_one(self):
        rewritten = table(process(10, argv=["sleep", "60"]))
        rust = self.rust_pass(self.home("rust", None), {"now": NOW, "tables": [table(process(10, IDENTIFIED)), rewritten]})
        self.assertEqual(rust["calls"][:2], [["freeze", 10], ["end", 10]])
        self.assertIn(SENTENCE_FOR["left"], rust["lines"])
        self.assertEqual(rust["status"], exitcodes.INCOMPLETE)

    def test_a_look_with_an_unread_entry_is_incomplete(self):
        for tables in ([{**table(process(10)), "unread_entries": 1}], [table(process(10, IDENTIFIED))] * 3 + [{**table(process(11)), "unread_entries": 1}]):
            with self.subTest(len(tables)):
                shutil.rmtree(self.root / "rust", True)
                rust = self.rust_pass(self.home("rust", None), {"now": NOW, "tables": tables})
                self.assertEqual(rust["status"], exitcodes.INCOMPLETE)
                self.assertNotIn(SENTENCE_FOR["quiet"], rust["lines"])
                self.assertIn(SENTENCE_FOR["not-read"], rust["lines"])

    def test_processes_hidden_from_saw_leave_the_pass_incomplete(self):
        rust = self.rust_pass(self.home("rust", None), {"now": NOW, "tables": [{**table(process(10)), "hidden": True}]})
        self.assertEqual(rust["status"], exitcodes.INCOMPLETE)
        self.assertNotIn(SENTENCE_FOR["quiet"], rust["lines"])
        self.assertIn("hidden from `saw watch`", rust["lines"])

    def test_a_low_open_file_limit_never_gives_the_all_clear(self):
        decoys = [subprocess.Popen(["/bin/sh", "-c", "sleep 4; :"]) for _ in range(300)]
        target = subprocess.Popen(["/bin/sh", "-c", f': "{IDENTIFIED}"; sleep 4; :'])
        try:
            time.sleep(0.5)
            home = self.home("rust", None)
            limited = lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (400, 400))
            printed = subprocess.run([str(self.probe_program)], input=json.dumps({"now": NOW, "live": True, "env": environment_for(home)}),
                                     capture_output=True, text=True, check=True, env={**os.environ}, preexec_fn=limited).stdout
            rust = json.loads(printed)
        finally:
            for child in [*decoys, target]:
                child.wait()
        self.assertNotIn(SENTENCE_FOR["quiet"], rust["lines"])
        self.assertTrue(["freeze", target.pid] in rust["calls"] or rust["status"] == exitcodes.INCOMPLETE, rust)

    def test_a_full_record_keeps_the_newest_of_each_kind(self):
        rows = {f"k{index:04}": {"first": "2026-01-01T00:00:00+00:00", "last": f"2026-{1 + index % 12:02}-01T00:00:00+00:00",
                                 "times": 1, "identified": index % 3 == 0, "ended": 0, "last_ended": ""} for index in range(1700)}
        self.assert_same({"tables": [table(process(11, OBFUSCATED))]}, record=signed_record(rows))


if __name__ == "__main__":
    unittest.main()
