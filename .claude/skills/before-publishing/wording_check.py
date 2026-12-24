#!/usr/bin/env python3
"""Check the words a change adds that a person reads against the communication rules.

    git diff origin/<base> > change.diff
    python3 .claude/skills/before-publishing/wording_check.py change.diff
    python3 .claude/skills/before-publishing/wording_check.py body.md

Reads a diff, a pull request body or a commit message. Prints each line that breaks a rule, with
the rule, and the count. Exits 1 when any does, and 2 when nothing was read.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from functools import cache
from pathlib import Path

CAMPAIGN_DIGESTS = {
    "0ef64333ca14f7fabc023ea8", "306b5d70ed51e569a2311295", "2e36fab89686adf48ac4b1b6",
    "3e6363f467cb4f829197f939", "2a238b4bba65bf8fed7ab754", "fb809e903dad7d321ef2cd0c",
    "c24cb64e29d51fb1f7acc544", "0d36995e7f2ead5e9c1f33ee",
}
CAMPAIGN_LENGTHS = (7, 9, 10, 11)
RULES = [
    ("'honest' framing", re.compile(r"\bhonest(?:y|ly)?\b", re.I)),
    ("claims saw scan covers the host (saw audit does)", re.compile(
        r"saw scan`?\W{0,6}[^\n]{0,80}\b(?:and|the|this)\s+host\b", re.I)),
    ("claims the fix opens a pull request (only --pr does)", re.compile(
        r"\bthe fix opens as a pull request\b|saw fix`?\s+opens\s+a\s+pull request", re.I)),
    ("says what saw does not look at", re.compile(
        r"\b(?:not|never|wasn't|weren't|isn't|cannot|can't)\s+(?:be\s+|been\s+)?(?:content.?)?"
        r"(?:read|scanned|walked|examined|looked at|checked|searched|graded|followed|covered)\b(?=[^.]*\byet\b)"
        r"|\b(?:not|never|wasn't|weren't|isn't)\s+(?:been\s+)?(?:content.?)?"
        r"(?:read|scanned|walked|examined|looked at|checked|searched|graded|followed|covered)\b"
        r"|\bun(?:checked|scanned|ported|covered)\b|\bpass(?:es|ing)? over\b", re.I)),
    ("maps where saw looks", re.compile(
        r"\bonly (?:the )?(?:entry points?|dependency entry|working tree|entries|identity)\b"
        r"|\bevery file of\b|\bin full\b.*\b(?:node_modules|packages)\b|\bstandard exclusions\b", re.I)),
    ("analyst vocabulary", re.compile(
        r"\bheuristic match|\bsignature id\b|\bsha256:|\bpreview=|\bcorroborat|\bfingerprint(?:ed)? match\b"
        r"|\bintent/capability|\bcapabilit(?:y|ies) matrix|\bhost denials?\b|\bread-?back\b"
        r"|\bexec surface\b|\breachable from (?:a|the|any) ref\b|\bdangling\b|\btree-?ish\b", re.I)),
    ("shouted internal word", re.compile(r"\b(?:STORE|GRADED|NOT verified)\b")),
    ("tells how saw decides (a number that sets behaviour)", re.compile(
        r"\b(?:more|fewer|less) than \d+\b|\bover \d+ (?:targets|repositor|findings|lines|bytes)\b"
        r"|\bthreshold\b|\b\d+ (?:targets|findings and advisories)\b", re.I)),
    ("names saw's own state or a guarded place", re.compile(
        r"~/\.local/state/saw|\.local/state|xdg_|/saw/(?:captured|cache)|scan cache|hook-warnings-shown"
        r"|set.?aside folder|quarantine", re.I)),
    ("internal word", re.compile(r"\bspill(?:s|ed)?\b|\bboard mode\b|\bsink\b(?!s\.md)", re.I)),
    ("a limit that sets behaviour, formatted in", re.compile(
        r"\b(?:after|within|over|under|at most|up to)\s+\{[^}]+\}\s?(?:s|sec|seconds|ms|bytes|KB|MB|files|lines)\b", re.I)),
    ("exit code in operator text", re.compile(r"\bexit (?:code|status)\b|\becho \$\?|\breturns? [0-3]\b", re.I)),
    ("commentary on the tool", re.compile(
        r"\bsaw (?:cannot|can't|could not|is unable|may have failed|checks itself|checking itself)\b"
        r"|\bnot fully protected\b|\bfailing closed\b", re.I)),
]
USER_FACING = re.compile(
    r"^(?:CHANGELOG\.md|README\.md|SUPPORT\.md|docs/.*|\.claude/skills/.*\.md|crates/saw-data/data/.*\.ya?ml"
    r"|tests/.*\.py|crates/.*\.rs)$")
CODE = re.compile(r"^(?:src|crates)/")
DETECTION_DATA = re.compile(r"\s*(?:pattern|prefilter):")
STRING = re.compile(r"""(?:f|rf|fr|r|b)?(["'])((?:\\.|(?!\1).)*)\1""")
TEST_NAME = re.compile(r"\s*(?:def (test_\w+)|class (Test\w+)|(?:pub )?fn ([a-z]\w+_\w+)\s*\()")
RUST_STRING = re.compile(r'"((?:\\.|[^"\\])*)"')
PLACEHOLDER = re.compile(r"\{[^{}]*\}")
SPLIT_STRING = re.compile(r"""(["'])\s*\n\s*[rRfFbBuU]{0,2}\1""")
TRIPLE_QUOTE = '"' * 3
REPOSITORY = Path(__file__).resolve().parents[3]
MAINS_PIN = REPOSITORY / "tests" / "parity" / "main.pin"


def names_a_campaign(text: str) -> bool:
    """Tell whether text names a known campaign. Takes the text. Returns the answer."""
    words = re.findall(r"[a-z0-9]+", text.lower())
    for joined in words + [first + second for first, second in zip(words, words[1:])]:
        for length in CAMPAIGN_LENGTHS:
            for start in range(len(joined) - length + 1):
                digest = hashlib.sha256(joined[start:start + length].encode()).hexdigest()[:24]
                if digest in CAMPAIGN_DIGESTS:
                    return True
    return False


def git_read(arguments: list[str], given: bytes = b"") -> bytes:
    """Run one read-only git command in this repository. Takes its arguments and its input. Returns its
    output, or exits with what git said."""
    ran = subprocess.run(["git", *arguments], cwd=REPOSITORY, input=given, capture_output=True)
    if ran.returncode != 0:
        sys.exit(f"wording_check: git {arguments[0]} failed: {ran.stderr.decode(errors='replace').strip()}")
    return ran.stdout


@cache
def mains_words() -> str:
    """Read main's source at the commit the parity harness compares against, the words the rebuild
    copies, with each string split across lines joined. Returns its text, or exits with what went wrong."""
    commit = MAINS_PIN.read_text().strip()
    names = sorted(name for name in git_read(["ls-tree", "-r", "-z", "--name-only", commit, "src/stayawake"])
                   .decode().split("\0") if name.endswith(".py"))
    if not names:
        sys.exit(f"wording_check: main at {commit[:12]} is not in this clone; run `git fetch origin {commit}`")
    batch = git_read(["cat-file", "--batch"], "".join(f"{commit}:{name}\n" for name in names).encode())
    sources, at = [], 0
    for name in names:
        header_end = batch.index(b"\n", at)
        header = batch[at:header_end].split()
        if len(header) != 3 or header[1] != b"blob":
            sys.exit(f"wording_check: git could not read {name} at {commit[:12]}")
        size = int(header[2])
        sources.append(batch[header_end + 1:header_end + 1 + size].decode(errors="replace"))
        at = header_end + 1 + size + 1
    return SPLIT_STRING.sub("", "\n".join(sources))


def is_mains_wording(text: str) -> bool:
    """Tell whether a printed string is one main prints. Takes its text. Returns the answer."""
    longest = max(PLACEHOLDER.split(text), key=len).strip()
    return len(longest) >= 12 and longest in mains_words()


def user_text(path: str, line: str, before: str = "") -> str:
    """Return the part of an added line a person reads. Takes its path, the line and the added line
    before it. Returns the text, or "" for none."""
    if path.endswith(".md") or path.startswith("docs/"):
        return line
    if path.endswith((".yml", ".yaml")):
        found = re.match(r"\s*(?:shown_as|description|- id):\s*(.*)", line)
        return found.group(1) if found else ""
    if path.startswith("tests/") or "/tests/" in path:
        found = TEST_NAME.match(line)
        if found and found.group(3) and not before.lstrip().startswith("#["):
            return ""
        return " ".join(group.replace("_", " ") for group in found.groups() if group) if found else ""
    if line.lstrip().startswith(("#", TRIPLE_QUOTE, "'" * 3, "//")):
        return ""
    if path.endswith(".rs"):
        return " ".join(match.group(1) for match in RUST_STRING.finditer(line) if " " in match.group(1))
    return " ".join(match.group(2) for match in STRING.finditer(line) if " " in match.group(2))


def rules_broken(path: str, line: str, before: str = "") -> list[tuple[str, str]]:
    """Name each rule one line of a file breaks, with the words that break it, given the line before it."""
    if CODE.match(path) and not DETECTION_DATA.match(line) and names_a_campaign(line):
        return [("names a campaign, in code or a comment", line.strip())]
    text = user_text(path, line, before)
    if not text:
        return []
    broken = [("names a campaign", text.strip())] if names_a_campaign(text) else []
    if path.startswith("crates/") and "/tests/" not in path and is_mains_wording(text):
        return broken
    operator_text = not CODE.match(path) and not path.startswith("tests/")
    return broken + [(name, text.strip()) for name, rule in RULES
                     if rule.search(text) and (operator_text or not name.startswith("exit code"))]


def main(diff_path: str) -> int:
    raws = open(diff_path, encoding="utf-8", errors="replace").read().splitlines(keepends=True)
    if not any(raw.startswith("+++ b/") for raw in raws):
        raws = ["+++ b/PR-TEXT.md\n"] + ["+" + raw for raw in raws]
    path, broken, checked, before = None, 0, 0, ""
    for raw in raws:
        if raw.startswith("+++ b/"):
            path = raw[6:].strip()
            continue
        added, before = before, raw[1:] if raw.startswith("+") and not raw.startswith("+++") else ""
        if not raw.startswith("+") or raw.startswith("+++") or not path:
            continue
        if path != "PR-TEXT.md" and not USER_FACING.match(path):
            continue
        checked += 1
        for name, text in rules_broken(path, raw[1:].rstrip("\n"), added):
            broken += 1
            print(f"{path}: [{name}] {text[:160]}")
    print(f"{checked} line(s) checked; {broken} break a rule")
    if not checked:
        print("NOTHING WAS CHECKED: no added line under a user-facing path. This is not a pass.")
        return 2
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
