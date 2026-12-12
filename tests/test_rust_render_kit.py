"""saw-ui and saw-utils' `safe_text` answer as main's `utils.render` and `utils.textsafe` answer:
the markers and colours, paint, rule, wrap, block with its marker-column guard and marked_list, over
widths, indents, markers, ordered lists, colour on and off, and hostile text that starts with an icon;
and every `textsafe` function over control characters, separators, bidi, backticks, pipes, workflow
commands and lone surrogates."""
import itertools
import os
from unittest import mock

from stayawake.utils import render, textsafe

from tests.support.rust_probe import ProbeCase

_TEXTS = [
    "", "   ", "word", "a short line of words", "\tindented\twith tabs\tand\nnew lines\r\nhere",
    "one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen",
    "see ~/.config/some/really/long/path/that/never/breaks/at/all/node_modules/pkg/index.js now",
    "well-known hyphen-ated words-that-could-break --flag --another-flag x-y-z",
    "→ fix  this looks like saw's own words", "⚠ act now  • nudge  ✓ ok  ? unknown  ✗ fail  · meta",
    "name\u00a0with\u3000odd\u2028spaces \x1c\x1d split", "x " * 60,
    "a/very/long/path/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa → fix  rm a file named to look like advice",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ✓ clean • then • more",
    "trailing spaces    ", "\u3000 lead with an ideographic space", "\v\f vertical and form feeds",
]
_WIDTHS = [0, 1, 9, 20, 33, 80]
_INDENTS = [0, 2, 7]
_MARKERS = ["", "→ ", "→ fix  ", "• ", "⚠ ", "12. "]
_CODES = [None, "", render.SEVERITY["critical"], render.STATUS["RESIDUE"]]
_HOSTILE = [
    "", "plain", "a`b`c", "x|y||z", "::error::boom", "mid ##[group]line ##[error]", ":::",
    "\n\r\t\x00\x1b[31mred\x1b]8;;evil\x07", "\u202erlo\u2066iso\u2028ls\u2029ps\x85nel",
    "\ud800lone\udfffsurrogates", "\u3000\x1cx\xa0", "  spaced  ", "y" * 700, "ʼalready",
]


class TheRenderKitIsMains(ProbeCase):

    package = "saw-ui"
    example = "render_kit_probe"

    def assert_answers(self, cases: list[tuple[dict, object]]) -> None:
        answers = self.probe([request for request, _ in cases])
        for (request, expected), answer in zip(cases, answers, strict=True):
            self.assertEqual(answer["out"], expected, request)

    def test_the_markers_and_colours_are_mains(self):
        [answer] = self.probe([{"op": "tables"}])
        self.assertEqual(answer["out"], {"marker": render.MARKER, "severity": render.SEVERITY, "status": render.STATUS,
                                         "link": render.LINK, "reset": render.RESET})

    def test_paint_and_rule_are_mains(self):
        cases = [({"op": "paint", "text": text, "code": code, "color": on}, render.paint(text, code, on=on))
                 for text, code, on in itertools.product(_TEXTS[:4], _CODES, (False, True))]
        cases += [({"op": "rule", "width": width}, render.rule(width)) for width in _WIDTHS]
        cases += [({"op": "rule", "width": width, "char": "=-"}, render.rule(width, "=-")) for width in _WIDTHS]
        self.assert_answers(cases)

    def test_wrap_is_mains(self):
        cases = [({"op": "wrap", "text": text, "width": width, "indent": indent, "hanging": hanging},
                  render.wrap(text, width, indent=indent, hanging=hanging))
                 for text, width, indent, hanging in itertools.product(_TEXTS, _WIDTHS, _INDENTS, (None, 0, 4, 11))]
        self.assert_answers(cases)

    def test_block_and_its_marker_column_guard_are_mains(self):
        cases = [({"op": "block", "text": text, "indent": indent, "width": width, "marker": marker, "code": code,
                   "color": on},
                  render.block(text, indent=indent, width=width, marker=marker, code=code, color=on))
                 for text, width, indent, marker, code, on
                 in itertools.product(_TEXTS, _WIDTHS, _INDENTS, _MARKERS, _CODES[1:3], (False, True))]
        self.assert_answers(cases)

    def test_marked_lists_are_mains(self):
        lists = [[], ["one"], _TEXTS[1:], [text for text in _TEXTS if "→" in text or "⚠" in text] * 4]
        cases = [({"op": "marked_list", "items": items, "ordered": ordered, "indent": indent, "width": width,
                   "start": start, "code": code, "color": on},
                  render.marked_list(items, ordered=ordered, indent=indent, width=width, start=start, code=code,
                                     color=on))
                 for items, ordered, indent, width, start, code, on
                 in itertools.product(lists, (False, True), _INDENTS, _WIDTHS[2:], (1, 0, -3, 7, 98), _CODES[1:3],
                                      (False, True))]
        self.assert_answers(cases)

    def test_every_textsafe_function_is_mains(self):
        calls = {"sanitize": textsafe.sanitize, "code": textsafe.code, "quoted": textsafe.quoted,
                 "table_cell": textsafe.table_cell, "plain": textsafe.plain}
        cases = [({"op": op, "points": [ord(ch) for ch in text], "limit": limit}, call(text, limit))
                 for (op, call), text, limit in itertools.product(calls.items(), _HOSTILE, (0, 5, 300, 4096))]
        self.assert_answers(cases)

    def test_home_shown_is_mains(self):
        paths = ["/opt/home/someone", "/opt/home/someone/dev/app", "/opt/home/someoneelse/x", "/srv/a\nb::c",
                 "/opt/home/someone/\u202ex", "/"]
        cases = []
        for home, path in itertools.product(["/opt/home/someone", "/opt/home/someone/", "/"], paths):
            with mock.patch.dict(os.environ, {"HOME": home}):
                expected = textsafe.home_shown(path)
            cases.append(({"op": "home_shown", "points": [ord(ch) for ch in path], "home": [ord(ch) for ch in home],
                           "limit": 4096}, expected))
        self.assert_answers(cases)
