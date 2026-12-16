"""The lines a git hook prints, written by saw-present, are main's lines byte for byte: each verdict's warning from
main's `_tell`, and the lines for a scan in progress, a clone scanned clean, a scan cut at its time limit and a scan
that did not finish, with colour and without."""
import io
import json
import shutil
import subprocess
import unittest
from contextlib import redirect_stderr
from unittest import mock

from stayawake.bots.security import hook
from stayawake.bots.security.models import ScanReport, ScanResult, Severity
from tests.support import scan_reports
from tests.support.rust_probe import built_example

_SHOWN = "~/dev/café repo"
_QUOTED = "'/home/u/dev/café repo'"
_TOLD = {1: "infected", 2: "not verified", 0: "to review", None: None}


def _fields(result: ScanResult) -> dict:
    return scan_reports.fields_of(ScanReport("t", [result]))["results"][0]


def _results() -> list[ScanResult]:
    finding = scan_reports.finding
    many = [finding(f"sig-{index}", path=f"src/f{index}.js", line=index,
                    confidence="heuristic" if index % 2 else "confirmed") for index in range(8)]
    odd = [finding("ghost-package", path="a\tb‮/" + "x" * 320 + ".js", line=0),
           finding("evil-merge", path="0123456789ab", commit_sha="0123456789abcdef", category="code-loader")]
    made = [result for report in scan_reports.made_up_reports() for result in report.results]
    return made + [ScanResult("many", "local", findings=many), ScanResult("odd", "local", findings=odd),
                   ScanResult("suspect only", "local", findings=[f for f in many if f.confidence == "heuristic"]),
                   ScanResult("unread and suspect", "local", findings=[many[1]], error="a.js: could not be read")]


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class TheHooksLinesAreMains(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.probe = built_example("saw-present", "hook_messages_probe")
        cls.words = scan_reports.words()

    def rusts(self, requests: list[dict]) -> list[dict]:
        done = subprocess.run([str(self.probe)], input="\n".join(json.dumps(r) for r in requests),
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return [json.loads(line) for line in done.stdout.splitlines()]

    def mains(self, colour: bool, write) -> tuple:
        err = io.StringIO()
        with mock.patch("stayawake.bots.security.hook_report.supports_color", return_value=colour), \
                redirect_stderr(err):
            returned = write()
        return err.getvalue(), returned

    def test_each_verdicts_warning_is_mains(self):
        results = _results()
        for colour in (False, True):
            requests = [{"lines": "told", "shown": _SHOWN, "quoted_root": _QUOTED, "color": colour,
                         "result": _fields(result), "words": self.words} for result in results]
            for result, rust in zip(results, self.rusts(requests), strict=True):
                with self.subTest(target=result.target, colour=colour):
                    text, returned = self.mains(colour, lambda: hook._tell(result, _SHOWN, f"saw scan {_QUOTED}", _QUOTED))
                    self.assertEqual((rust["text"], rust["told"]), (text, _TOLD[returned]))

    def test_the_lines_around_a_scan_are_mains(self):
        def err() -> io.StringIO:
            return __import__("sys").stderr

        mains = {
            "scanned_clean": lambda: print(hook._paint(f"✓ {hook._BRAND}: {_SHOWN} scanned clean.", "ok", err()), file=err()),
            "not_fully_scanned": lambda: (
                print(hook._paint(f"⚠  {hook._BRAND}: {_SHOWN} was not fully scanned, so it is not known to be clean.", "warn", err()), file=err()),
                print("   " + hook._paint("Scan it yourself:", "dim", err()) + " " + hook._cmd(f"saw scan {_QUOTED}", err()), file=err())),
            "did_not_finish": lambda: print(hook._paint(f"⚠  {hook._BRAND}: the scan did not finish, so this repository is not known to be clean. "
                                                        "Run `saw scan` in this repository.", "warn", err()), file=err()),
        }
        for colour in (False, True):
            names = list(mains)
            requests = [{"lines": name, "shown": _SHOWN, "quoted_root": _QUOTED, "color": colour} for name in names]
            for name, rust in zip(names, self.rusts(requests), strict=True):
                with self.subTest(lines=name, colour=colour):
                    self.assertEqual(rust["text"], self.mains(colour, mains[name])[0])
        [scanning] = self.rusts([{"lines": "scanning", "shown": _SHOWN, "quoted_root": _QUOTED}])
        self.assertEqual(scanning["text"], f"{hook._BRAND}: scanning {_SHOWN} for supply-chain worms…")


if __name__ == "__main__":
    unittest.main()
