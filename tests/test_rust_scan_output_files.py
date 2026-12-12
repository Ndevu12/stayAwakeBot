"""saw-present writes `saw scan --json`, the `-d` bundle's `latest.json` and `latest.md`, and the SARIF
log as main's writers write them, byte for byte, for made-up reports, for large scans and for the
reports main's scan makes of the parity corpus."""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from stayawake.bots.security import sarif
from stayawake.bots.security.redaction import redact_payload
from stayawake.bots.security.sinks import json_sink, render
from stayawake.utils.release import RELEASE

from tests.parity import corpus
from tests.support import scan_reports
from tests.support.rust_probe import built_example

# Fixed in the rebuild: the status column keeps main's words, with the render kit's icon for main's emoji.
_STATUS_LABELS = {"| ❌ INFECTED |": "| ⚠ INFECTED |", "| 🟡 SUSPICIOUS |": "| • SUSPICIOUS |",
                  "| ⚠️ error |": "| ? error |", "| 🧹 RESIDUE |": "| • RESIDUE |", "| ✅ clean |": "| ✓ clean |"}


def _labelled(markdown: str) -> str:
    for emoji, label in _STATUS_LABELS.items():
        markdown = markdown.replace(emoji, label)
    return markdown


_MAINS = {
    "json": lambda payload: json.dumps(json_sink._in_plain_words(payload), indent=2) + "\n",
    "kept-json": lambda payload: json.dumps(redact_payload(payload), indent=2) + "\n",
    "markdown": lambda payload: _labelled(render.render_markdown(redact_payload(payload))),
    "sarif": lambda payload: json.dumps(sarif.build_sarif(payload), indent=2) + "\n",
}


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class TheKeptAndPrintedReportsAreMains(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.probe = built_example("saw-present", "scan_output_probe")
        cls.words = scan_reports.words()

    def rust_texts(self, cases: list[tuple]) -> list[str]:
        requests = [{"report": scan_reports.fields_of(report), "words": self.words, "surface": surface,
                     "release": RELEASE} for report, surface in cases]
        done = subprocess.run([str(self.probe)], input="\n".join(json.dumps(r) for r in requests),
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return [json.loads(line)["text"] for line in done.stdout.splitlines()]

    def assert_same(self, reports) -> None:
        cases = [(report, surface) for report in reports for surface in _MAINS]
        for (report, surface), rust in zip(cases, self.rust_texts(cases), strict=True):
            with self.subTest(surface=surface, targets=[r.target for r in report.results][:4]):
                self.assertEqual(rust, _MAINS[surface](report.to_payload()))

    def test_reports_that_reach_every_line(self):
        self.assert_same(scan_reports.reports_for_writers())

    def test_large_scans(self):
        self.assert_same([scan_reports.large_fleet(45, 3), scan_reports.large_fleet(41, 120)])

    def test_the_reports_mains_scan_makes_of_the_corpus(self):
        work = Path(tempfile.mkdtemp(prefix="kept-report-"))
        self.addCleanup(shutil.rmtree, work, True)
        self.assert_same(scan_reports.corpus_reports(corpus.build(work / "corpus")))


if __name__ == "__main__":
    unittest.main()
