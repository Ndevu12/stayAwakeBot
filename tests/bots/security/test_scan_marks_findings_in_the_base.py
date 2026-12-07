#!/usr/bin/env python3
"""`saw scan --base COMMIT` marks each finding the repository already holds at COMMIT, and changes
nothing else the scan reports."""
from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from stayawake.bots.security import service
from stayawake.bots.security.service import workers as scan_workers
from stayawake.bots.security.signatures import load_signatures
from stayawake.bots.security.targets import LocalRepoTarget, ScanOptions
from stayawake.bots.security.sinks.render import render_markdown, render_terminal
from tests.support.gitrepo import GitSandbox
from tests.support.samples import loader_line

LOADER = loader_line() + "\n"
ALREADY_IN_BASE = "already in the base"


def _scan(paths: list[Path], base: str | None = None) -> tuple[dict, int, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = service.scan(None, paths=[str(path) for path in paths], json_out=True, no_stream=True,
                            jobs=1, base=base)
    payload = json.loads(out.getvalue())
    payload.pop("generated_at", None)
    return payload, code, err.getvalue()


def _marks(payload: dict) -> dict[str, set]:
    """Return each finding's path, grouped by its `in_base` value."""
    marks: dict[str, set] = {}
    for result in payload["results"]:
        for finding in result["findings"]:
            marks.setdefault(repr(finding.get("in_base", "absent")), set()).add(finding["path"])
    return marks


def _without_marks(payload: dict) -> dict:
    """Return the payload without what `--base` adds."""
    for result in payload["results"]:
        result.pop("base", None)
        for finding in result["findings"]:
            finding.pop("in_base", None)
    return payload


class AFindingInAFile(GitSandbox):
    def _base_with_an_infected_file(self) -> tuple[Path, str]:
        repo = self.new_repo()
        self.write(repo, "README.md", "readme\n")
        self.write(repo, "app.js", LOADER)
        return repo, self.commit(repo, "base")

    def test_a_file_the_head_keeps_from_the_base_is_in_the_base(self):
        repo, base = self._base_with_an_infected_file()
        self.write(repo, "README.md", "readme\nmore\n")
        self.commit(repo, "head")
        payload, _code, _err = _scan([repo], base)
        self.assertEqual(_marks(payload), {"True": {"app.js"}})
        self.assertEqual(payload["results"][0]["base"], base)

    def test_a_file_the_head_adds_is_not_in_the_base(self):
        repo, base = self._base_with_an_infected_file()
        self.write(repo, "new.js", LOADER)
        self.commit(repo, "head")
        payload, _code, _err = _scan([repo], base)
        self.assertEqual(_marks(payload), {"True": {"app.js"}, "False": {"new.js"}})

    def test_a_file_the_head_changed_and_is_still_infected_is_in_the_base(self):
        repo, base = self._base_with_an_infected_file()
        self.write(repo, "app.js", "// changed in the head\n" + LOADER)
        self.commit(repo, "head")
        payload, _code, _err = _scan([repo], base)
        self.assertEqual(_marks(payload), {"True": {"app.js"}})

    def test_a_file_the_base_holds_clean_is_not_in_the_base(self):
        repo = self.new_repo()
        self.write(repo, "app.js", "module.exports = {};\n")
        base = self.commit(repo, "base")
        self.write(repo, "app.js", LOADER)
        self.commit(repo, "head")
        payload, _code, _err = _scan([repo], base)
        self.assertEqual(_marks(payload), {"False": {"app.js"}})

    def test_the_reports_say_which_findings_are_in_the_base(self):
        repo, base = self._base_with_an_infected_file()
        self.write(repo, "new.js", LOADER)
        self.commit(repo, "head")
        payload, _code, _err = _scan([repo], base)
        payload["generated_at"] = "now"
        line = f"{ALREADY_IN_BASE} ({base[:10]})"
        for report in (render_terminal(payload), render_markdown(payload)):
            marked = [text for text in report.splitlines() if ALREADY_IN_BASE in text]
            in_base = sum(1 for result in payload["results"] for finding in result["findings"]
                          if finding["in_base"])
            self.assertEqual(len(marked), in_base)
            self.assertTrue(all(base[:10] in text for text in marked), report)
        self.assertIn(line, render_terminal(payload))


class ARemoteTarget(GitSandbox):
    def test_a_fetched_base_marks_the_clones_findings(self):
        repo = self.new_repo()
        self.write(repo, "app.js", LOADER)
        base = self.commit(repo, "base")
        self.write(repo, "new.js", LOADER)
        self.commit(repo, "head")

        class Fetched(LocalRepoTarget):
            def __init__(self, slug, opts, token=None):
                super().__init__(repo, slug, opts)

            def clone(self):
                return True

            def cleanup(self):
                return None

        job = scan_workers.RemoteScanJob("your-org/repo", ScanOptions(), None, load_signatures(), [], base)
        with mock.patch.object(scan_workers, "RemoteRepoTarget", Fetched):
            result = scan_workers.scan_remote(job).result
        self.assertEqual(result.base, base)
        self.assertEqual({(finding.path, finding.in_base) for finding in result.findings},
                         {("app.js", True), ("new.js", False)})


class AFindingInACommit(GitSandbox):
    def _merges(self, payload: dict) -> list[dict]:
        merges = [finding for result in payload["results"] for finding in result["findings"]
                  if finding.get("commit_sha")]
        self.assertTrue(merges, "the forged merge was not found")
        return merges

    def test_a_forged_merge_the_base_holds_is_in_the_base(self):
        repo, merge = self.evil_merge_repo()
        self.write(repo, "after.js", "after\n")
        self.commit(repo, "after the merge")
        payload, _code, _err = _scan([repo], merge)
        self.assertEqual({finding["in_base"] for finding in self._merges(payload)}, {True})

    def test_a_forged_merge_only_the_head_holds_is_not_in_the_base(self):
        repo, merge = self.evil_merge_repo()
        payload, _code, _err = _scan([repo], self.rev(repo, f"{merge}^1"))
        self.assertEqual({finding["in_base"] for finding in self._merges(payload)}, {False})


class WhatTheBaseNeverChanges(GitSandbox):
    def _infected_head(self) -> tuple[Path, str]:
        repo = self.new_repo()
        self.write(repo, "app.js", LOADER)
        base = self.commit(repo, "base")
        self.write(repo, "new.js", LOADER)
        self.commit(repo, "head")
        return repo, base

    def test_without_a_base_no_finding_carries_the_field(self):
        repo, _base = self._infected_head()
        payload, _code, err = _scan([repo])
        self.assertEqual(set(_marks(payload)), {"'absent'"})
        self.assertNotIn("base", payload["results"][0])
        self.assertNotIn(ALREADY_IN_BASE, err)

    def test_a_base_changes_no_verdict_finding_or_exit(self):
        repo, base = self._infected_head()
        plain, plain_code, _err = _scan([repo])
        marked, marked_code, _err = _scan([repo], base)
        self.assertEqual(marked_code, plain_code)
        self.assertEqual(_without_marks(marked), plain)

    def test_an_unreadable_base_marks_nothing_says_so_once_and_keeps_the_verdict(self):
        repo, base = self._infected_head()
        other = self.new_repo("other")
        self.write(other, "lib.js", LOADER)
        self.commit(other, "other")
        plain, plain_code, _err = _scan([repo, other])
        for unreadable in ("no-such-commit", "--output=x"):
            with self.subTest(base=unreadable):
                payload, code, err = _scan([repo, other], unreadable)
                self.assertEqual(code, plain_code)
                self.assertEqual(payload, plain)
                self.assertEqual(err.count("could not be read"), 1, err)
                self.assertIn(unreadable, err)
        payload, _code, err = _scan([repo, other], base)
        self.assertEqual([("base" in result) for result in payload["results"]], [True, False])
        self.assertEqual(err.count("could not be read"), 1, err)
        self.assertIn("other", err.split("could not be read", 1)[1])


if __name__ == "__main__":
    unittest.main()
