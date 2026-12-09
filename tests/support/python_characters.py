#!/usr/bin/env python3
"""Python's character rules from the running interpreter, and the data file saw-model reads them
from. `python -m tests.support.python_characters` writes the file."""
from __future__ import annotations

import sys
import unicodedata
from pathlib import Path

DATA_FILE = Path(__file__).resolve().parents[2] / "crates" / "saw-model" / "data" / "python_characters.txt"
CODE_POINTS = range(0x110000)


def _line_boundary(ch: str) -> bool:
    return len(("a" + ch + "b").splitlines()) > 1


RULES = {
    "assigned": lambda ch: unicodedata.category(ch) != "Cn",
    "space": str.isspace,
    "alnum": str.isalnum,
    "printable": str.isprintable,
    "line_boundary": _line_boundary,
}


def rule_ranges(rule) -> list[tuple[int, int]]:
    """List the code points a rule holds for. Takes the rule. Returns the inclusive ranges."""
    ranges: list[tuple[int, int]] = []
    for code in CODE_POINTS:
        if not rule(chr(code)):
            continue
        if ranges and ranges[-1][1] == code - 1:
            ranges[-1] = (ranges[-1][0], code)
        else:
            ranges.append((code, code))
    return ranges


def decimal_runs() -> list[tuple[int, int, int]]:
    """List the decimal digits with their values. Returns `(first, last, value of first)` runs whose
    values rise by one."""
    runs: list[tuple[int, int, int]] = []
    for code in CODE_POINTS:
        value = unicodedata.decimal(chr(code), None)
        if value is None:
            continue
        if runs and runs[-1][1] == code - 1 and runs[-1][2] + code - runs[-1][0] == value:
            runs[-1] = (runs[-1][0], code, runs[-1][2])
        else:
            runs.append((code, code, value))
    return runs


def render() -> str:
    """Write the data file's text from the running interpreter. Returns the text."""
    version = sys.version.split()[0]
    lines = [f"# Python's character rules, written by tests/support/python_characters.py from Python {version}.",
             f"python {version}", f"unicode {unicodedata.unidata_version}"]
    for name, rule in RULES.items():
        lines += [f"{name} {first:04X} {last:04X}" for first, last in rule_ranges(rule)]
    lines += [f"decimal {first:04X} {last:04X} {value}" for first, last, value in decimal_runs()]
    return "\n".join(lines) + "\n"


def read_data(text: str) -> dict:
    """Read the data file's text. Takes the text. Returns its version lines and, for each rule, its
    set of code points, with `decimal` mapping each digit to its value."""
    data: dict = {name: set() for name in RULES}
    data["decimal"] = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        name, *fields = line.split(" ")
        if name in ("python", "unicode"):
            data[name] = fields[0]
            continue
        first, last = int(fields[0], 16), int(fields[1], 16)
        if name == "decimal":
            data["decimal"].update({code: int(fields[2]) + code - first for code in range(first, last + 1)})
        else:
            data[name].update(range(first, last + 1))
    return data


if __name__ == "__main__":
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    DATA_FILE.write_text(render(), encoding="utf-8")
