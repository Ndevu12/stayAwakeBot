"""After each `saw watch` pass the Rust tells the operator what main's teller tells them: the same
notifications through a stand-in notifier, the same record of what was told, kept or held back the
same way, on the same prepared records and acknowledgements. Each side writes in a folder of its own."""
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security import watchack, watchrecord, watchteller
from stayawake.utils import notify
from tests.support.harden_homes import tree_of
from tests.support.rust_probe import built_example

START = 1_797_000_000_000_000
MINUTE = 60_000_000
EPOCH = "0123456789abcdef"


def passes(*kinds_at: tuple) -> list:
    return [{"kinds": list(kinds), "now": START + at} for kinds, at in kinds_at]


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
class WatchTellerMatchesMain(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.probe_program = built_example("saw-cli", "watch_teller_probe")

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="watch-teller-")).resolve()
        self.addCleanup(shutil.rmtree, self.root, True)

    def folder(self, side: str, record, acknowledgement) -> Path:
        folder = self.root / side
        shutil.rmtree(folder, True)
        folder.mkdir(parents=True)
        for name, content in (("watch-events.json", record), ("watch-acknowledged.json", acknowledgement)):
            if content == "folder":
                (folder / name).mkdir()
            elif content is not None:
                (folder / name).write_text(content if isinstance(content, str) else json.dumps(content))
        return folder

    def main_tell(self, folder: Path, request: dict) -> dict:
        record, acknowledgement = folder / "watch-events.json", folder / "watch-acknowledged.json"
        answers, sent, now = request.get("answers", []), [], [0.0]

        class StandIn:
            def send(self, title, body, *, urgent=False, replaces=0):
                state = answers[len(sent)] if len(sent) < len(answers) else notify.SENT
                sent.append([title, body, urgent])
                return notify.Delivery(state)

        tell = watchteller.teller(StandIn(), load=lambda: watchrecord.load(record), save=lambda r: watchrecord.save(r, record),
                                  clock=lambda: now[0], local=lambda t: time.gmtime(t + request.get("offset", 0)),
                                  acknowledged=lambda: watchack.load_acknowledgement(acknowledgement))
        kept = []
        with mock.patch.object(watchrecord, "new_epoch", lambda: EPOCH):
            for one in request["passes"]:
                now[0] = one["now"] / 1e6
                try:
                    tell(tuple(one["kinds"]))
                    kept.append(True)
                except OSError:
                    kept.append(False)
        return {"kept": kept, "sent": sent}

    def rust_tell(self, folder: Path, request: dict) -> dict:
        given = {**request, "epoch": EPOCH, "record": str(folder / "watch-events.json"),
                 "acknowledgement": str(folder / "watch-acknowledged.json")}
        printed = subprocess.run([str(self.probe_program)], input=json.dumps(given), capture_output=True, text=True,
                                 check=True, env={**os.environ}).stdout
        return json.loads(printed)

    def assert_same(self, request: dict, record=None, acknowledgement=None) -> dict:
        main = self.main_tell(self.folder("main", record, acknowledgement), request)
        rust = self.rust_tell(self.folder("rust", record, acknowledgement), request)
        self.assertEqual(rust, main)
        self.assertEqual(tree_of(self.root / "rust"), tree_of(self.root / "main"))
        return main

    def test_quiet_passes_before_and_after_the_daily_hour(self):
        quiet = passes((["quiet"], 0), (["quiet"], 10_000_000), (["quiet"], 6 * MINUTE))
        for offset in (-8 * 3600, 0, 5 * 3600 + 1800):
            with self.subTest(offset):
                main = self.assert_same({"passes": quiet, "offset": offset})
                self.assertEqual(bool(main["sent"]), offset != -8 * 3600)
                self.assertTrue((self.root / "main" / "watch-events.json").is_file())

    def test_each_kind_of_pass(self):
        for kinds in (["ended"], ["returned"], ["left"], ["unnamed"], ["not-read"], ["pass-failed"], ["not-remembered"],
                      ["ended", "returned", "left", "unnamed"], ["left", "not-remembered"]):
            with self.subTest(kinds):
                self.assert_same({"passes": passes((kinds, 0), (kinds, MINUTE), (["quiet"], 20 * MINUTE), (kinds, 70 * MINUTE)),
                                  "offset": -8 * 3600})

    def test_failed_passes_are_told_after_enough_of_them(self):
        main = self.assert_same({"passes": passes(*((["not-read"], n * MINUTE) for n in range(12)))})
        self.assertIn(["saw", "`saw watch` could not finish a pass. Run `saw watch status`.", False], main["sent"])

    def test_a_notifier_that_fails_pauses_sending(self):
        for answer in ("failed", "unavailable", "unconfirmed"):
            with self.subTest(answer):
                self.assert_same({"passes": passes((["returned"], 0), (["returned"], MINUTE), (["left"], 3 * MINUTE),
                                                   (["returned"], 20 * MINUTE)), "answers": [answer, answer, "sent"]})

    def test_an_acknowledgement_settles_what_harden_dealt_with(self):
        record = {"epoch": "abc", "returns_seen": 2, "unacknowledged": 100.5, "not_stopped": 200, "saved": 1797000000,
                  "pending": {"came-back": True, "not-stopped": True}, "told": {"came-back": 1796999990.25}}
        for acknowledgement in ({"epoch": "abc", "through": 2, "not_stopped": 200.0}, {"epoch": "abc", "through": 1},
                                {"epoch": "abd", "through": 2}, "not json", "folder"):
            with self.subTest(acknowledgement):
                self.assert_same({"passes": passes((["quiet"], 0), (["returned"], MINUTE))}, record, acknowledgement)

    def test_odd_records(self):
        records = {"not json": "{", "a list": "[]", "future times": {"told": {"ended": 1e18}, "urgent_at": 1e18, "backoff": 3600,
                                                                    "backoff_until": 1797000100},
                   "wrong shapes": {"failures": True, "since": {"ended": 2, "Bad": 1, "left": -1}, "daily_for": 5, "epoch": "XYZ",
                                    "window_reopened": 1, "watching_since": "x"},
                   "many kinds": {"since": {f"kind-{chr(97 + n % 26)}{'a' * (n // 26)}": n for n in range(40)}},
                   "returns at the most": {"epoch": "abc", "returns_seen": 10 ** 9, "unacknowledged": 1.0},
                   "a folder": "folder"}
        for name, record in records.items():
            with self.subTest(name):
                self.assert_same({"passes": passes((["returned", "not-read"], 0), (["quiet"], MINUTE))}, record)


    def test_each_notifier_is_handed_what_mains_is(self):
        texts = ["saw", "Code was running here that could not be stopped. Run `saw harden`.", "- -leading dashes", "",
                 "<b>&amp;</b> é \x07 bell", "::set-output ##[error] " + "x" * 300, "\u202e reversed \u2028 line"]
        for title in texts[:3]:
            for body in texts:
                for urgent in (False, True):
                    ran = []
                    capture = lambda argv, **given: ran.append(argv) or subprocess.CompletedProcess(argv, 0, "u 7", "")
                    notify.OsascriptNotifier(run=capture, binary="/usr/bin/osascript").send(title, body, urgent=urgent)
                    notify.FreedesktopNotifier(run=capture, binary="/usr/bin/busctl", runtime_dir=str(self.root), uid=lambda: 7,
                                               lstat=lambda path: os.stat_result((0o140000, 0, 0, 0, 7, 0, 0, 0, 0, 0))
                                               ).send(title, body, urgent=urgent)
                    notify.WindowsNotifier(run=capture, binary="powershell.exe").send(title, body, urgent=urgent)
                    rust = self.rust_tell(self.root, {"notifier": True, "title": title, "body": body, "urgent": urgent})
                    self.assertEqual([rust["apple"], rust["bus"], rust["windows"]], ran)
                    self.assertEqual(rust["windows_text"], [notify._clean(title), notify._clean(body)])


if __name__ == "__main__":
    unittest.main()
