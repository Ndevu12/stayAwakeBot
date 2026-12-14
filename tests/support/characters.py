#!/usr/bin/env python3
"""Python's character rules from the running interpreter, and the data file saw-utils reads them
from. `python -m tests.support.characters` writes the file."""
from __future__ import annotations

import sys
import unicodedata
from pathlib import Path

import _sre

try:
    from re._casefix import _EXTRA_CASES as EXTRA_CASES
except ImportError:
    from sre_compile import _ignorecase_fixes as EXTRA_CASES

DATA_FILE = Path(__file__).resolve().parents[2] / "crates" / "saw-utils" / "data" / "characters.txt"
CODE_POINTS = range(0x110000)


def _line_boundary(ch: str) -> bool:
    return len(("a" + ch + "b").splitlines()) > 1


def _control_or_line_separator(ch: str) -> bool:
    category = unicodedata.category(ch)
    return (category[0] == "C" and category != "Cs") or category in ("Zl", "Zp")


def _sigma_ends_final(before: str) -> bool:
    return (before + chr(0x3A3)).lower()[-1] == chr(0x3C2)


RULES = {
    "assigned": lambda ch: unicodedata.category(ch) != "Cn",
    "space": str.isspace,
    "alnum": str.isalnum,
    "alpha": str.isalpha,
    "printable": str.isprintable,
    "line_boundary": _line_boundary,
    "cased": lambda ch: _sre.unicode_iscased(ord(ch)),
    "digit": str.isdigit,
    "identifier_start": str.isidentifier,
    "identifier_continue": lambda ch: ("a" + ch).isidentifier(),
    "case_ignorable": lambda ch: _sigma_ends_final("A" + ch) and not _sigma_ends_final(ch),
    "final_sigma_cased": lambda ch: _sigma_ends_final(ch),
    "control_or_line_separator": _control_or_line_separator,
    "name_mark": lambda ch: unicodedata.category(ch) in ("Mn", "Mc", "Pc"),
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


def lowercase_runs() -> list[tuple[int, int, int, int]]:
    """List the characters sre lowers to another character. Returns `(first, last, step, shift)` runs:
    every `step`-th code point from first to last lowers to itself plus shift."""
    lowered = [(code, _sre.unicode_tolower(code) - code) for code in CODE_POINTS if _sre.unicode_tolower(code) != code]
    runs: list[list[int]] = []
    for code, shift in lowered:
        if runs and runs[-1][3] == shift and code - runs[-1][1] == runs[-1][2] and runs[-1][2] in (1, 2):
            runs[-1][1] = code
        elif runs and runs[-1][0] == runs[-1][1] and runs[-1][3] == shift and code - runs[-1][1] in (1, 2):
            runs[-1][1:3] = [code, code - runs[-1][1]]
        else:
            runs.append([code, code, 1, shift])
    return [tuple(run) for run in runs]


def casefolds() -> list[tuple[int, tuple[int, ...]]]:
    """List the characters `str.casefold` changes. Returns each with the code points it folds to."""
    return [(code, tuple(map(ord, chr(code).casefold()))) for code in CODE_POINTS if chr(code).casefold() != chr(code)]


def full_lowerings() -> list[tuple[int, tuple[int, ...]]]:
    """List the characters `str.lower` lowers to more than sre's one character. Returns each with the
    code points it lowers to."""
    return [(code, tuple(map(ord, chr(code).lower()))) for code in CODE_POINTS
            if chr(code).lower() != chr(_sre.unicode_tolower(code))]


def uppercases() -> list[tuple[int, tuple[int, ...]]]:
    """List the characters `str.upper` changes. Returns each with the code points it is written as."""
    return [(code, tuple(map(ord, chr(code).upper()))) for code in CODE_POINTS if chr(code).upper() != chr(code)]


def titles() -> list[tuple[int, tuple[int, ...]]]:
    """List the characters whose title case, as `str.capitalize` writes a first character, differs
    from how `str.upper` writes them. Returns each with the code points it is title-cased to."""
    return [(code, tuple(map(ord, chr(code).capitalize()))) for code in CODE_POINTS
            if chr(code).capitalize() != chr(code).upper()]


def render() -> str:
    """Write the data file's text from the running interpreter. Returns the text."""
    version = sys.version.split()[0]
    lines = [f"# Python's character rules, written by tests/support/characters.py from Python {version}.",
             f"python {version}", f"unicode {unicodedata.unidata_version}"]
    for name, rule in RULES.items():
        lines += [f"{name} {first:04X} {last:04X}" for first, last in rule_ranges(rule)]
    lines += [f"decimal {first:04X} {last:04X} {value}" for first, last, value in decimal_runs()]
    lines += [f"lower {first:04X} {last:04X} {step} {shift}" for first, last, step, shift in lowercase_runs()]
    lines += [f"fold {key:04X} " + " ".join(f"{other:04X}" for other in others)
              for key, others in sorted(EXTRA_CASES.items())]
    lines += [f"casefold {code:04X} " + " ".join(f"{folded:04X}" for folded in into) for code, into in casefolds()]
    lines += [f"lowerfull {code:04X} " + " ".join(f"{lowered:04X}" for lowered in into) for code, into in full_lowerings()]
    lines += [f"upper {code:04X} " + " ".join(f"{capital:04X}" for capital in into) for code, into in uppercases()]
    lines += [f"title {code:04X} " + " ".join(f"{titled:04X}" for titled in into) for code, into in titles()]
    return "\n".join(lines) + "\n"


def read_data(text: str) -> dict:
    """Read the data file's text. Takes the text. Returns its version lines and, for each rule, its
    set of code points, with `decimal` mapping each digit to its value."""
    data: dict = {name: set() for name in RULES}
    data.update(decimal={}, lower={}, fold={}, casefold={}, lowerfull={}, upper={}, title={})
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        name, *fields = line.split(" ")
        if name in ("python", "unicode"):
            data[name] = fields[0]
            continue
        if name in ("fold", "casefold", "lowerfull", "upper", "title"):
            data[name][int(fields[0], 16)] = tuple(int(field, 16) for field in fields[1:])
            continue
        first, last = int(fields[0], 16), int(fields[1], 16)
        if name == "lower":
            step, shift = int(fields[2]), int(fields[3])
            data["lower"].update({code: code + shift for code in range(first, last + 1, step)})
        elif name == "decimal":
            data["decimal"].update({code: int(fields[2]) + code - first for code in range(first, last + 1)})
        else:
            data[name].update(range(first, last + 1))
    return data


if __name__ == "__main__":
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    DATA_FILE.write_text(render(), encoding="utf-8")
