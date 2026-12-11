#!/usr/bin/env python3
"""A long finding saw wrote itself is shortened in its middle on the terminal, never at its end.

#2081: a merge finding was cut at 300 characters, mid-word, inside the reason it quotes, so the
terminal dropped the two facts it ends with: whether the change is still in the working tree and
who made it.
"""
from __future__ import annotations

import unittest

from stayawake.bots.security.sinks.render import render_terminal

_LIVENESS = "5 of 12 still present in the working tree byte-for-byte"
_AUTHOR = "by dev@example.test"
_MERGE_EVIDENCE = (
    "12 file(s) where this merge added lines neither side had; "
    "e.g. ['src/components/navigation/sidebar/SidebarItem.tsx', "
    "'src/components/navigation/sidebar/SidebarSection.tsx', "
    "'src/components/navigation/topbar/TopbarMenu.tsx'] "
    "(recorded content differs from the clean auto-merge at a path that did NOT conflict — git "
    "cannot produce this, so it was edited during the merge); "
    f"{_LIVENESS}; {_AUTHOR}")


def _found_line(evidence: str) -> str:
    finding = {"signature_id": "evil-merge", "category": "evil-merge", "severity": "medium",
               "confidence": "heuristic", "path": "0123456789", "commit_sha": "0123456789abcdef",
               "description": "d", "evidence": evidence, "composed_evidence": True}
    payload = {"summary": {"targets": 1, "infected": 0, "suspicious": 1, "findings": 1,
                           "critical": 0, "high": 0},
               "generated_at": "t",
               "results": [{"target": "repo", "source": "local", "infected": False,
                            "suspicious": True, "error": None, "notes": [], "advisories": [],
                            "summary": {"total": 1, "max_severity": "medium"},
                            "findings": [finding]}]}
    out = render_terminal(payload, color=False)
    return next(line.strip() for line in out.splitlines() if line.strip().startswith("found:"))


class TestALongFindingKeepsItsEnding(unittest.TestCase):
    def test_the_liveness_note_and_the_author_stay_on_the_line(self):
        self.assertGreater(len(_MERGE_EVIDENCE), 300)
        line = _found_line(_MERGE_EVIDENCE)
        self.assertTrue(line.endswith(f"{_LIVENESS}; {_AUTHOR}`"), line)

    def test_it_still_opens_with_what_was_found_and_says_it_was_shortened(self):
        line = _found_line(_MERGE_EVIDENCE)
        self.assertTrue(line.startswith("found: `12 file(s) where this merge added lines neither "
                                        "side had; "), line)
        self.assertIn("…", line)

    def test_it_stays_bounded(self):
        self.assertLessEqual(len(_found_line(_MERGE_EVIDENCE)), len("found: ``") + 300)

    def test_a_finding_that_fits_is_shown_whole(self):
        short = f"1 new file(s) this merge added that neither side had; {_LIVENESS}; {_AUTHOR}"
        self.assertEqual(_found_line(short), f"found: `{short}`")


if __name__ == "__main__":
    unittest.main()
