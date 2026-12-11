"""saw-model's scan report says what main's `ScanReport` says of itself: the verdicts, the counts and
the `scan` document, from made-up reports and from main's own scans of the parity corpus."""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.parity import corpus
from tests.support import scan_reports
from tests.support.rust_probe import built_example

_REASONS = [None, "", "merges left", "unreadable", "later", "merges left"]


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class TheScanReportSaysWhatMainsSays(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.probe = built_example("saw-model", "scan_report_probe")

    def answers(self, requests: list[dict]) -> list[dict]:
        done = subprocess.run([str(self.probe)], input="\n".join(json.dumps(r) for r in requests),
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return [json.loads(line) for line in done.stdout.splitlines()]

    def assert_documents_match(self, reports) -> None:
        answers = self.answers([{"report": scan_reports.fields_of(r)} for r in reports])
        self.assertEqual(len(answers), len(reports))
        for report, answer in zip(reports, answers):
            with self.subTest(targets=[r.target for r in report.results]):
                self.assertEqual(answer["document"], json.dumps(report.to_payload(), indent=2))

    def test_made_up_reports(self):
        self.assert_documents_match(scan_reports.made_up_reports())

    def test_the_reports_mains_scan_makes_of_the_corpus(self):
        work = Path(tempfile.mkdtemp(prefix="scan-report-"))
        self.addCleanup(shutil.rmtree, work, True)
        reports = scan_reports.corpus_reports(corpus.build(work / "corpus"))
        self.assertTrue(any(r.any_infected for r in reports))
        self.assert_documents_match(reports)

    def test_recording_why_a_scan_is_incomplete(self):
        from stayawake.bots.security.models import ScanReport, ScanResult
        for merges in (None, "", "merges left"):
            for start in (None, "", "merges left", "earlier"):
                with self.subTest(merges=merges, start=start):
                    result = ScanResult("t", "local", error=start, merges_left_unchecked=merges)
                    request = {"report": scan_reports.fields_of(ScanReport("t", [result])),
                               "keep_first_error": [[0, reason] for reason in _REASONS]}
                    for reason in _REASONS:
                        result.keep_first_error(reason)
                    answer = self.answers([request])[0]
                    self.assertEqual(answer["error"], [result.error])
                    self.assertEqual(answer["error_besides_unchecked_merges"], [result.error_besides_unchecked_merges])


if __name__ == "__main__":
    unittest.main()
