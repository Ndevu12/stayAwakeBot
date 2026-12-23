"""Runs one `saw scan` line with main and with the Rust probe, each on a fresh output folder, and requires the same
streams, exit status and files. The lines a scan of several targets prints once each target finishes may come in
another order on each side: each side's must count up from one, and they are compared in sorted order. A warning
starts with the toolkit's icon in the rebuild where main prints its emoji, and main's is relabelled to match. A case
that scripts GitHub's answers gets them on both sides, and the requests each side sent are compared too."""
from __future__ import annotations

import re
from unittest import mock

from tests.support.isolation import environment_for
from tests.support.scan_report_runs import entries, environment, kept_by_purpose, mains_run, reset, rusts_run

TARGET_LINE = re.compile(r"^  \[(\d+)/(\d+)\] (.*)$")


def target_lines_in_any_order(stderr: str) -> str:
    """Put the lines a scan of several targets prints as each finishes in one order, once they count up from one.
    Takes standard error. Returns it with those lines sorted and their counts left out."""
    lines = stderr.split("\n")
    places = [index for index, line in enumerate(lines) if TARGET_LINE.match(line)]
    found = [TARGET_LINE.match(lines[index]) for index in places]
    counts = [int(line[1]) for line in found]
    if counts != list(range(1, len(found) + 1)):
        raise AssertionError(f"the target lines do not count up from one: {counts}")
    for index, line in zip(places, sorted(f"  [?/{line[2]}] {line[3]}" for line in found)):
        lines[index] = line
    return "\n".join(lines)


class BothSides:
    """Compares a `saw scan` line's runs on both sides. A test case using it sets `root`, `home`, `out`,
    `kept_home` and `probe`."""

    def both(self, *argv: str, extra: dict = None, prepare=None, relabel: bool = True, any_order: bool = False,
             normalise=None, answers: list = None, parts: tuple = None) -> dict:
        """Run main's `saw scan` and the Rust one on a fresh output folder each, and require the same streams,
        exit status and files. Takes the arguments, the case's variables, what to put in the output folder first,
        whether to relabel main's Markdown, whether target lines may come in any order, what rewrites each
        side's standard error before the sides are compared, the answers each request to GitHub gets, and which
        parts of a run to compare, all of them when none is named. Returns main's run."""
        from tests.test_rust_advisory_database import with_the_kits_icon
        from tests.test_rust_scan_output_files import _labelled
        sides = {}
        for side in ("main", "rust"):
            reset(self.out, self.kept_home)
            self.out.mkdir()
            self.home.mkdir(exist_ok=True)
            if prepare:
                prepare(self.out)
            variables = environment({**environment_for(self.home), "TMPDIR": str(self.root)}, extra or {})
            answer = (self._mains_answered(list(argv), variables, answers) if side == "main"
                      else rusts_run(self.probe, list(argv), variables, self.out, answers))
            if answers is not None:
                answer["requests"] = [{**request, "headers": [[name.lower(), value] for name, value in request["headers"]]}
                                      for request in answer["requests"]]
            answer["kept"] = kept_by_purpose(answer, self.kept_home)
            answer["files"] = entries(self.out)
            if side == "main":
                answer["stderr"] = "\n".join(with_the_kits_icon(line) for line in answer["stderr"].split("\n"))
            if any_order:
                answer["stderr"] = target_lines_in_any_order(answer["stderr"])
            if normalise:
                answer["stderr"] = normalise(answer["stderr"])
            sides[side] = answer
        if relabel:
            for found in [sides["main"]["files"], *(kept for _, kept in sides["main"]["kept"].values())]:
                for name, entry in found.items():
                    if name.endswith(".md") and entry[0] != "link":
                        entry[1] = _labelled(entry[1])
        self.assertEqual(*({part: side[part] for part in parts or side} for side in (sides["rust"], sides["main"])))
        return sides["main"]

    def _mains_answered(self, argv: list, variables: dict, answers) -> dict:
        """Run main's `saw scan`, each request to GitHub answered from `answers` and kept when they are given."""
        if answers is None:
            return mains_run(argv, variables, self.out)
        from tests.test_rust_scan_alert import Recorder
        recorder = Recorder(answers)
        with mock.patch("urllib.request.urlopen", recorder):
            answer = mains_run(argv, variables, self.out)
        return {**answer, "requests": recorder.requests}
