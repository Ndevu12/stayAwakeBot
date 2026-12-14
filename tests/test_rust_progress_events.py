"""saw-present writes `--progress jsonl` events, and finishes a covered run, exactly as main does."""
import json
import unittest

from tests.support.live_output_runs import ERROR_ON_A_TERMINAL, PIPES, LiveOutputParity

_LABELS = [
    "checking credentials…", "checking editors...", "  padded label …  ", "…", "...", "   ", "",
    "vérifier les clés", "İstanbul ΣΑΣ step", "\x1b[31mred\x1b[0m label", "a::b ##[error] c", "line\nbreak\u2028sep",
    "under_score-dash.dot/slash", "x" * 250, "word " * 40, "١٢٣ digits ½ ²", "\u200bzero\u200dwidth",
]
_PATHS = ["/repo/one", "", "  ", "C:\\work\\two", "/repo/with\ttab/é", "::/repo", "p" * 230]


def every_operation() -> list[list]:
    """Return progress operations that reach each event and each field."""
    operations = [["start", 4], ["start", 9]]
    for at, label in enumerate(_LABELS):
        operations.append(["step", label, label, at, len(_LABELS)])
        operations.append(["step", "own id " + label, "shown", None, None])
    for at, path in enumerate(_PATHS):
        operations.append(["target", path, at, None])
        operations.append(["plan", path, 10, 2048, 3, 4, 60, 120])
        operations.append(["progress", path, "walk", None, 10])
        operations.append(["progress", path, "read", 5, 10])
    return operations


class ProgressEventsAreMains(LiveOutputParity):

    def run_both(self, request: dict, streams=PIPES):
        main, rust = self.both({"action": "events", "command": "scan", **request}, {}, streams)
        self.assertEqual(rust, main)
        return main

    def test_every_event_and_field(self):
        main = self.run_both({"progress": True, "ops": every_operation(), "returns": 0})
        events = [json.loads(line) for line in main[1].decode().splitlines()]
        self.assertEqual({event["event"] for event in events}, {"start", "step", "target", "plan", "progress", "done"})

    def test_a_run_that_never_started_still_says_it_started(self):
        self.run_both({"progress": True, "ops": [["step", "only step…", "only step…", None, None]], "returns": 1})

    def test_a_failed_run_reports_the_unfinished_status(self):
        main = self.run_both({"progress": True, "ops": [["start", 2]], "returns": "raises"})
        self.assertIn(b'"exit": 2', main[1])
        self.assertEqual(main[0], b"raised\n")

    def test_a_second_done_is_ignored(self):
        self.run_both({"progress": True, "ops": [["start", None], ["done", 3], ["done", 0]], "returns": 0})

    def test_each_returned_status(self):
        for code in (0, 1, 2, 3, 4):
            with self.subTest(code=code):
                self.run_both({"progress": True, "ops": [], "returns": code})

    def test_nothing_is_written_when_the_run_asked_for_none(self):
        for streams in (PIPES, ERROR_ON_A_TERMINAL):
            with self.subTest(streams=streams):
                main = self.run_both({"progress": False, "ops": every_operation(), "returns": 0}, streams)
                self.assertEqual(main[1], b"")


if __name__ == "__main__":
    unittest.main()
