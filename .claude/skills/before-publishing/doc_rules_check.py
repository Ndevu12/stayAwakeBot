#!/usr/bin/env python3
"""Check a diff, a pull request body and a commit message against the documentation and commenting rules.

    git diff origin/<base> > change.diff
    python3 .claude/skills/before-publishing/doc_rules_check.py change.diff [--pr body.md] [--commit message.txt]

Prints each problem and the count. Exits 1 when there is any.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REASON = re.compile(r";\s|\bso\b|\bbecause\b|\bsince\b(?! the last)|\bas (?:it|the|a|an|fdopendir|git)\b|\bwhich means\b|"
                    r"\bin order to\b|\bnever an\b|\botherwise\b|\brather than\b|\binstead of\b|\bnever through\b|"
                    r"\bowned by\b|\bno one else\b|\bonly when\b|\bwhen it must\b|\bwhen it is not\b")
RULE_IN_RETURNS = re.compile(r"Returns?\b[^.]*\b(only|unless|when|if)\b[^.]*\b(and|or|with|no)\b")
DOC_LINE = re.compile(r"^\+\s*(///|//!|#)\s?(.*)$|^\+\s*(\"\"\"|''')(.*)$")
TRIPLE_QUOTE = '"' * 3
THRESHOLD = re.compile(r"(?<![#\d])\b\d{2,}\b(?!\))")
DECIDES = re.compile(r"\b(?:asks?|tells?|checks?|decides?|judges?|knows?|sees?) whether\b|\bexactly (?:one|the one)\b"
                     r"|\bonly (?:when|if) (?:the|its|it|a|an)\b|\bkeys? on\b|\bclaims? to be\b|\bbacks? up a finding\b"
                     r"|\bcorroborat|\brecogni[sz]", re.I)
NOT_READ_YET = re.compile(r"\bnot (?:yet|ported)\b|\bhas not (?:been )?ported\b|\bun(?:checked|ported|scanned|covered)\b"
                          r"|\b(?:cannot|can't|could not) be (?:read|checked|scanned|covered)\b(?=[^.]*\byet\b)"
                          r"|\bpass(?:es|ing)? over\b", re.I)
PLATFORM = re.compile(r"\b(?:Windows|macOS|Linux|Unix|BSD|POSIX)\b")
SOURCE_CITATION = re.compile(r"\b\w+\.(?:c|h|py)\b|\blines? \d|\(\d{3,4}(?:-\d{3,4})?\)|\b\d{3,4}-\d{3,4}\b"
                             r"|\bgit v?2\.\d|\bv\d+\.\d+\.\d+")
LONGEST_DOC = 2
LIMIT = re.compile(r"\b(?:not|never|cannot|can't|could not|yet|stand-in|rather than|instead of)\b", re.I)
GENERAL_WORDS = ("paths", "path", "text", "string", "str", "bytes", "sorted", "sort", "joined", "join", "normpath", "os",
                 "style", "like", "way", "form", "view", "holds", "reads", "writes")
PYTHON_NAME = re.compile(rf"python_(?:{'|'.join(GENERAL_WORDS)})(?![a-z0-9])|(?<![a-z0-9])(?:{'|'.join(GENERAL_WORDS)})_python"
                         rf"|Python(?:{'|'.join(w.capitalize() for w in GENERAL_WORDS)})(?![a-z])", re.I)
PYTHON_BEHAVIOUR = ("as Python", "the way Python", "Python's", "Python holds", "Python reads", "Python writes",
                    "Python sorts", "os.path", "PurePosixPath", "Path(", "os.fsdecode", "os.fsencode", "fnmatch",
                    "as main does", "as main's")
PYTHON_IN_DOC = re.compile("|".join(rf"(?<!\w){re.escape(phrase)}" for phrase in PYTHON_BEHAVIOUR))
TAKES_RETURNS = re.compile(r"(?:^|[.!?]\s)\s*(?:Takes|Returns) ")
RUST_LITERAL = re.compile(r"r(#*)\".*?\"\1|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])'")


def doc_lines(diff: str):
    current = ""
    in_docstring = False
    for line in diff.splitlines():
        if line.startswith("+++ "):
            current, in_docstring = line[6:], False
            continue
        if line.startswith("@@"):
            in_docstring = False
            continue
        if not line.startswith(("+", " ")):
            continue
        added, body = line.startswith("+"), line[1:].strip()
        if current.endswith(".rs") and added and body.startswith("//"):
            if body.startswith("// SAFETY:"):
                yield current, body, "safety"
            else:
                yield current, body.lstrip("/!").strip(), "doc"
        elif current.endswith(".py"):
            if TRIPLE_QUOTE in body:
                if added:
                    yield current, body.replace(TRIPLE_QUOTE, "").strip(), "doc"
                if body.count(TRIPLE_QUOTE) == 1:
                    in_docstring = not in_docstring
            elif in_docstring:
                if added:
                    yield current, body, "doc"
            elif added and body.startswith("#"):
                yield current, body.lstrip("#").strip(), "comment"


def long_doc_comments(diff: str):
    current, run = "", 0
    for line in diff.splitlines() + [""]:
        if line.startswith("+++ "):
            current, run = line[6:], 0
            continue
        if current.endswith(".rs") and re.match(r"^\+\s*//[/!]", line):
            run += 1
            continue
        if run > LONGEST_DOC:
            yield current, run
        run = 0


def rust_lines(diff: str):
    current, previous = "", ""
    for line in diff.splitlines():
        if line.startswith("+++ "):
            current = line[6:]
            if previous == "--- /dev/null" and current.endswith(".rs"):
                yield current, Path(current).name, "file"
        elif line.startswith(("rename to ", "copy to ")) and line.endswith(".rs"):
            yield line.split(" to ", 1)[1], Path(line).name, "file"
        elif current.endswith(".rs") and line.startswith("+"):
            body = line[1:].strip()
            if body.startswith(("///", "//!")):
                yield current, body[3:].strip(), "doc"
            elif not body.startswith("//"):
                yield current, RUST_LITERAL.sub('""', body).split("//")[0], "code"
        previous = line


def check_diff(diff: str) -> list[str]:
    problems = [f"{path}: a doc comment of {lines} lines, the rule is at most {LONGEST_DOC}" for path, lines in long_doc_comments(diff)]
    for path, text, kind in doc_lines(diff):
        if kind in ("doc", "comment") and SOURCE_CITATION.search(text):
            problems.append(f"{path}: cites source lines or versions: {text}")
        if kind == "safety" and re.search(r"\b(as|because|since|so)\b", text):
            problems.append(f"{path}: SAFETY note gives a reason: {text}")
        if kind in ("doc", "comment") and REASON.search(text):
            problems.append(f"{path}: reason or rule clause: {text}")
        if kind == "doc" and RULE_IN_RETURNS.search(text):
            problems.append(f"{path}: Returns clause lists a decision rule: {text}")
    for path, text, kind in rust_lines(diff):
        if kind in ("file", "code") and PYTHON_NAME.search(text):
            problems.append(f"{path}: names Rust after Python: {text.strip()}")
        if kind == "doc" and PYTHON_IN_DOC.search(text):
            problems.append(f"{path}: doc comment retells Python: {text}")
        if kind == "doc" and TAKES_RETURNS.search(text):
            problems.append(f"{path}: doc comment lists Takes/Returns: {text}")
    return problems


def without_a_bots_text(body: str) -> str:
    """Leave out each part a review bot added to a pull request body, between the marks it writes."""
    return re.sub(r"<!-- This is an auto-generated comment: (.+?) -->.*?<!-- end of auto-generated comment: \1 -->", "", body, flags=re.S)


def check_prose(text: str, what: str, paragraphs: int) -> list[str]:
    problems = []
    blocks = [b for b in re.split(r"\n\s*\n", text.strip()) if b.strip() and not re.match(r"^(Refs|Closes) ", b.strip())]
    if len(blocks) > paragraphs:
        problems.append(f"{what}: {len(blocks)} paragraphs, the rule is at most {paragraphs}")
    if re.search(r"^#+ |^\s*[-*] ", text, re.M):
        problems.append(f"{what}: headings or lists")
    for number in THRESHOLD.findall(text):
        problems.append(f"{what}: a number that may be a threshold or count: {number}")
    if re.search(r"Co-Authored-By|Claude-Session|Generated with|claude\.ai/code|🤖", text):
        problems.append(f"{what}: attribution")
    for sentence in (" ".join(s.split()) for s in re.split(r"(?<=[.!?])\s+|\n\s*\n", text) if s.strip()):
        if DECIDES.search(sentence):
            problems.append(f"{what}: says how a check decides: {sentence}")
        if NOT_READ_YET.search(sentence):
            problems.append(f"{what}: names a gap in what saw reads: {sentence}")
        if PLATFORM.search(sentence) and LIMIT.search(sentence):
            problems.append(f"{what}: names a platform with a limit: {sentence}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("diff")
    parser.add_argument("--pr")
    parser.add_argument("--commit")
    options = parser.parse_args()
    problems = check_diff(Path(options.diff).read_text(errors="replace"))
    if options.pr:
        problems += check_prose(without_a_bots_text(Path(options.pr).read_text()), "PR body", 3)
    if options.commit:
        problems += check_prose(Path(options.commit).read_text(), "commit message", 2)
    for problem in problems:
        print(problem)
    print(f"{len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
