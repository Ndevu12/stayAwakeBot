"""saw-present decides whether to show live output, and writes the typewriter report and the
spinner over a silent step, exactly as main does."""
import re
import unittest

from tests.support.live_output_runs import (BOTH_ON_TERMINALS, ERROR_ON_A_TERMINAL, OUTPUT_ON_A_TERMINAL, PIPES,
                                            LiveOutputParity)

_SPINNER_FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
_STREAM_VARIABLE_SETS = [
    {}, {"STAYAWAKE_NO_STREAM": "1"}, {"NO_STREAM": "1"}, {"NO_STREAM": " "}, {"NO_STREAM": "0"},
    {"STAYAWAKE_STREAM": "1"}, {"STAYAWAKE_STREAM": "0"}, {"STAYAWAKE_STREAM": "off"}, {"STAYAWAKE_STREAM": " yes "},
    {"STAYAWAKE_STREAM": "1", "NO_STREAM": "1"}, {"NO_STREAM": "\udcff"}, {"STAYAWAKE_STREAM": "\udcff"},
]
_ASKED = [{}, {"on": True}, {"off": True}, {"on": True, "off": True}]
_REPORTS = ["", "one line", "  leading space, words  apart\tand a tab\n\nthen a gap", "é ✓ → wide 漢字 words",
            "ends with a newline\n", "word " * 120]


def spinner_drawing(written: bytes) -> tuple[str, int]:
    """Read a spinner's drawing. Takes what it wrote. Returns the label beside it and how many
    frames it drew, after checking each frame follows the last and the line ends wiped."""
    text = written.decode()
    frames = re.findall(r"\r\x1b\[K(.) ([^\r]*)", text)
    if not text.endswith("\r\x1b[K") or "".join(f"\r\x1b[K{f} {label}" for f, label in frames) + "\r\x1b[K" != text:
        raise AssertionError(f"not a spinner's drawing: {written!r}")
    if "".join(f for f, _label in frames) != (_SPINNER_FRAMES * (len(frames) // 10 + 1))[:len(frames)]:
        raise AssertionError(f"the frames turn out of order: {written!r}")
    return (frames[0][1] if frames else ""), len(frames)


class WhetherLiveOutputShowsIsMains(LiveOutputParity):

    def test_each_request_and_variable(self):
        for streams in (OUTPUT_ON_A_TERMINAL, ERROR_ON_A_TERMINAL, PIPES):
            for variables in _STREAM_VARIABLE_SETS:
                for asked in _ASKED:
                    with self.subTest(streams=streams, variables=variables, asked=asked):
                        main, rust = self.both({"action": "live", **asked}, variables, streams)
                        self.assertEqual(rust, main)


class TheTypewriterWritesMainsBytes(LiveOutputParity):

    def test_each_report_on_and_off(self):
        for streams in (OUTPUT_ON_A_TERMINAL, PIPES):
            for asked in ({}, {"on": True}, {"off": True}):
                for text in _REPORTS:
                    with self.subTest(streams=streams, asked=asked, text=text[:20]):
                        main, rust = self.both({"action": "report", "text": text, **asked}, {}, streams)
                        self.assertEqual(rust, main)


class TheSpinnerIsMains(LiveOutputParity):
    request = {"action": "spinner", "label": "checking credentials…", "index": 1, "of": 3, "seconds": 0.3}

    def test_it_turns_on_a_terminal_and_wipes_its_line(self):
        for streams, asked in ((ERROR_ON_A_TERMINAL, {}), (BOTH_ON_TERMINALS, {}), (PIPES, {"on": True})):
            with self.subTest(streams=streams, asked=asked):
                main, rust = self.both({**self.request, **asked}, {}, streams)
                self.assertEqual((rust[0], rust[2]), (main[0], main[2]))
                (main_label, main_frames), (rust_label, rust_frames) = spinner_drawing(main[1]), spinner_drawing(rust[1])
                self.assertEqual(rust_label, main_label)
                self.assertGreater(main_frames, 0)
                self.assertGreater(rust_frames, 0)

    def test_it_draws_nothing_when_live_output_is_off(self):
        for streams, asked, variables in ((PIPES, {}, {}), (ERROR_ON_A_TERMINAL, {"off": True}, {}),
                                          (ERROR_ON_A_TERMINAL, {"on": True}, {"NO_STREAM": "1"}),
                                          (OUTPUT_ON_A_TERMINAL, {}, {})):
            with self.subTest(streams=streams, asked=asked, variables=variables):
                main, rust = self.both({**self.request, **asked}, variables, streams)
                self.assertEqual(rust, main)
                self.assertEqual(main[1], b"")

    def test_progress_events_stand_in_for_it(self):
        for streams in (ERROR_ON_A_TERMINAL, PIPES):
            with self.subTest(streams=streams):
                main, rust = self.both({**self.request, "progress": True}, {}, streams)
                self.assertEqual(rust, main)
                self.assertIn(b'"event": "step"', main[1])


if __name__ == "__main__":
    unittest.main()
