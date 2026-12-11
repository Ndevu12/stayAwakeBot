"""saw-present writes the terminal report main's `render_terminal` writes, byte for byte, for made-up
reports, for the reports main's scan makes of the parity corpus, and for both layouts of a large scan:
the clean targets counted instead of listed, and the findings left to the full report.

One difference is named and fixed in the rebuild (#2081): main cuts saw's own evidence at 300
characters mid-word, so a merge finding loses how much of it is still in the working tree and who made
it. The rebuild keeps the opening and the closing clauses with "…" between, still at most 300
characters, and shows short evidence whole. Main's Python keeps its cut, so this difference stays until
the cutover."""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from stayawake.bots.security.sinks import render

from tests.parity import corpus
from tests.support import scan_reports
from tests.support.rust_probe import built_example

_LAYOUTS = [{"color": color, "collapse_clean_over": over, "detail": detail}
            for color in (False, True) for over in (0, 40) for detail in (True, False)]
_EVIDENCE_LIMIT = 300
_OPENING_KEPT = 100


def _middle_shortened(text: str, limit: int = _EVIDENCE_LIMIT) -> str:
    """Shorten saw's own evidence as the rebuild does (#2081). Takes the text. Returns it whole when it
    fits; else its opening, "…", and as many of its closing clauses as fit."""
    if len(text) <= limit:
        return text
    closing: list[str] = []
    for clause in reversed(text.split("; ")[1:]):
        if len("; ".join([clause, *closing])) > limit - _OPENING_KEPT - len("…; "):
            break
        closing.insert(0, clause)
    ending = "…; " + "; ".join(closing) if closing else "…"
    return text[:limit - len(ending)].rstrip("; ") + ending


_MAINS_SHOWN_EVIDENCE = render._shown_evidence


def _shown_as_the_rebuild_shows_it(ev, encode, *, composed=False):
    if composed and not isinstance(ev, dict):
        return encode(_middle_shortened(str(ev)), 2 * _EVIDENCE_LIMIT)
    return _MAINS_SHOWN_EVIDENCE(ev, encode, composed=composed)


def mains_text(report, layout: dict, *, with_2081_fixed: bool = True) -> str:
    """Write a report with main's terminal writer. Takes the report, the layout and whether to show
    long evidence as the rebuild does. Returns the text."""
    if not with_2081_fixed:
        return render.render_terminal(report.to_payload(), **layout)
    with mock.patch.object(render, "_shown_evidence", _shown_as_the_rebuild_shows_it):
        return render.render_terminal(report.to_payload(), **layout)


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class TheTerminalReportIsMains(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.probe = built_example("saw-present", "scan_output_probe")
        cls.words = scan_reports.words()

    def rust_texts(self, cases: list[tuple]) -> list[str]:
        requests = [{"report": scan_reports.fields_of(report), "words": self.words, "surface": "terminal", **layout}
                    for report, layout in cases]
        done = subprocess.run([str(self.probe)], input="\n".join(json.dumps(r) for r in requests),
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return [json.loads(line)["text"] for line in done.stdout.splitlines()]

    def assert_same(self, reports) -> None:
        cases = [(report, layout) for report in reports for layout in _LAYOUTS]
        for (report, layout), rust in zip(cases, self.rust_texts(cases), strict=True):
            with self.subTest(targets=len(report.results), layout=layout):
                self.assertEqual(rust, mains_text(report, layout))

    def test_reports_that_reach_every_line(self):
        self.assert_same(scan_reports.reports_for_writers())

    def test_both_layouts_of_a_large_scan(self):
        self.assert_same([scan_reports.large_fleet(45, 3), scan_reports.large_fleet(41, 0),
                          scan_reports.large_fleet(39, 2), scan_reports.large_fleet(40, 1)])

    def test_the_reports_mains_scan_makes_of_the_corpus(self):
        work = Path(tempfile.mkdtemp(prefix="terminal-report-"))
        self.addCleanup(shutil.rmtree, work, True)
        self.assert_same(scan_reports.corpus_reports(corpus.build(work / "corpus")))


class OnlyLongEvidenceSawWroteIsShownDifferently(unittest.TestCase):
    """#2081, fixed in the rebuild: the one way the rebuild's terminal report differs from main's."""

    def test_short_evidence_and_file_bytes_are_shown_as_main_shows_them(self):
        for report in scan_reports.reports_for_writers():
            long = any(f.composed_evidence and len(f.evidence or "") > _EVIDENCE_LIMIT
                       for r in report.results for f in (*r.findings, *r.advisories))
            if not long:
                with self.subTest(targets=[r.target for r in report.results]):
                    self.assertEqual(mains_text(report, _LAYOUTS[0]),
                                     mains_text(report, _LAYOUTS[0], with_2081_fixed=False))

    def test_a_long_merge_finding_keeps_its_ending_within_the_limit(self):
        evidence = scan_reports.LONG_MERGE_EVIDENCE
        shortened = _middle_shortened(evidence)
        self.assertLessEqual(len(shortened), _EVIDENCE_LIMIT)
        self.assertTrue(shortened.startswith("12 file(s) this merge added that neither side had; "), shortened)
        self.assertTrue(shortened.endswith("…; 5 of 12 still present in the working tree byte-for-byte; "
                                           "by dev@example.test"), shortened)
        self.assertEqual(_middle_shortened("short; by someone"), "short; by someone")


if __name__ == "__main__":
    unittest.main()
