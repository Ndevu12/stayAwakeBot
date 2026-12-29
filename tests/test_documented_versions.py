#!/usr/bin/env python3
"""The scanner version the documentation tells people to pin, and the one the security policy
supports, is the newest release.

A release cuts its section in CHANGELOG.md, so a release that leaves an older version in a setup
example or in the security policy fails here, in the same pull request.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
_RELEASED = re.compile(r"^## \[(\d+\.\d+\.\d+)\]", re.MULTILINE)
_PINNED = re.compile(r"^\s+version:\s*['\"]?(\d+\.\d+\.\d+)['\"]?\s*(#.*)?$", re.MULTILINE)
_SAID_TO_BE_PINNED = re.compile(r"\b(\d+\.\d+\.\d+) here\b")
_SUPPORTED = re.compile(r"^\| (\d+\.\d+\.\d+) \| Yes \|$", re.MULTILINE)
_UNSUPPORTED_BELOW = re.compile(r"^\| Below (\d+\.\d+\.\d+) \| No \|$", re.MULTILINE)


def _newest_release() -> str:
    """Read the newest released version from the changelog. Returns it."""
    found = _RELEASED.search((REPO / "CHANGELOG.md").read_text(encoding="utf-8"))
    assert found, "CHANGELOG.md names no released version"
    return found.group(1)


def _documented_versions() -> dict[str, list[str]]:
    """Collect every scanner version a setup example pins or the text beside it says it pins.
    Returns each page mapped to them."""
    pages = [REPO / "README.md", *sorted((REPO / "docs").rglob("*.md"))]
    out: dict[str, list[str]] = {}
    for page in pages:
        text = page.read_text(encoding="utf-8")
        pinned = [found[0] for found in _PINNED.findall(text)] + _SAID_TO_BE_PINNED.findall(text)
        if pinned:
            out[str(page.relative_to(REPO))] = pinned
    return out


class TestDocumentedVersions(unittest.TestCase):
    def test_every_setup_example_pins_the_newest_release(self):
        newest = _newest_release()
        documented = _documented_versions()
        self.assertTrue(documented, "no setup example pins a scanner version")
        for page, versions in documented.items():
            with self.subTest(page=page):
                self.assertEqual(set(versions), {newest})

    def test_the_security_policy_supports_only_the_newest_release(self):
        policy = (REPO / "SECURITY.md").read_text(encoding="utf-8")
        newest = _newest_release()
        self.assertEqual(_SUPPORTED.findall(policy), [newest])
        self.assertEqual(_UNSUPPORTED_BELOW.findall(policy), [newest])


if __name__ == "__main__":
    unittest.main()
