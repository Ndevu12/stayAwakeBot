"""saw-platform decides how much colour each standard stream takes exactly as main decides it."""
import unittest

from tests.support.live_output_runs import ERROR_ON_A_TERMINAL, OUTPUT_ON_A_TERMINAL, PIPES, LiveOutputParity

_VARIABLE_SETS = [
    {}, {"TERM": "xterm"}, {"TERM": "xterm-256color"}, {"TERM": "XTERM-256COLOR"}, {"TERM": "dumb"}, {"TERM": "DUMB"},
    {"TERM": " dumb "}, {"TERM": ""}, {"TERM": "screen.256"}, {"COLORTERM": "truecolor"}, {"COLORTERM": "24BIT"},
    {"COLORTERM": " truecolor ", "TERM": "xterm-256color"}, {"COLORTERM": "24bits"}, {"NO_COLOR": "1"},
    {"NO_COLOR": ""}, {"NO_COLOR": " "}, {"NO_COLOR": "0"}, {"NO_COLOR": "1", "CLICOLOR_FORCE": "1"},
    {"CLICOLOR_FORCE": "1"}, {"CLICOLOR_FORCE": "0"}, {"CLICOLOR_FORCE": "false"}, {"CLICOLOR_FORCE": "OFF"},
    {"CLICOLOR_FORCE": " yes "}, {"CLICOLOR_FORCE": "1", "TERM": "dumb"}, {"CLICOLOR_FORCE": "1", "CI": "true"},
    {"CLICOLOR_FORCE": "1", "COLORTERM": "24bit"}, {"FORCE_COLOR": "1"}, {"FORCE_COLOR": "3"}, {"FORCE_COLOR": "0"},
    {"FORCE_COLOR": "1", "TERM": "dumb"}, {"CI": "true"}, {"CI": "0"}, {"CI": "false"}, {"CI": ""}, {"CI": "\xa0no\xa0"},
    {"NO_COLOR": "\udcff"}, {"CLICOLOR_FORCE": "\udcff"}, {"TERM": "xterm-256\udcff"}, {"TERM": "dumb\udcff"},
    {"CI": "\udcff"},
]


class TheColourLevelIsMains(LiveOutputParity):

    def check(self, streams: dict[str, bool]):
        for variables in _VARIABLE_SETS:
            with self.subTest(variables=variables):
                main, rust = self.both({"action": "colour"}, variables, streams)
                self.assertEqual(rust, main)

    def test_with_standard_output_on_a_terminal(self):
        self.check(OUTPUT_ON_A_TERMINAL)

    def test_with_standard_error_on_a_terminal(self):
        self.check(ERROR_ON_A_TERMINAL)

    def test_with_neither_on_a_terminal(self):
        for variables in ({}, {"TERM": "xterm-256color", "COLORTERM": "truecolor"}, {"CLICOLOR_FORCE": "1"},
                          {"CLICOLOR_FORCE": "1", "TERM": "xterm-256color"}, {"FORCE_COLOR": "1"}):
            with self.subTest(variables=variables):
                main, rust = self.both({"action": "colour"}, variables, PIPES)
                self.assertEqual(rust, main)

    def test_the_cases_reach_every_level(self):
        for variables, streams, printed in (
                ({"CLICOLOR_FORCE": "1", "COLORTERM": "truecolor"}, PIPES, b"3 True 3 True\n"),
                ({"TERM": "xterm-256color"}, OUTPUT_ON_A_TERMINAL, b"2 True 0 False\n"),
                ({"TERM": "xterm"}, ERROR_ON_A_TERMINAL, b"0 False 1 True\n")):
            with self.subTest(variables=variables):
                self.assertEqual(self.both({"action": "colour"}, variables, streams)[0][0], printed)


if __name__ == "__main__":
    unittest.main()
