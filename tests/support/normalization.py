#!/usr/bin/env python3
"""Unicode's canonical normalization data from the running interpreter, and the data file saw-utils
composes and decomposes text by. `python -m tests.support.normalization` writes the file."""
from __future__ import annotations

import sys
import unicodedata
from pathlib import Path

DATA_FILE = Path(__file__).resolve().parents[2] / "crates" / "saw-data" / "data" / "normalization.txt"
CODE_POINTS = range(0x110000)
HANGUL_SYLLABLES = range(0xAC00, 0xD7A4)


def combining_runs() -> list[tuple[int, int, int]]:
    """List the code points of each combining class other than 0, as runs of one class."""
    runs: list[tuple[int, int, int]] = []
    for code in CODE_POINTS:
        klass = unicodedata.combining(chr(code))
        if not klass:
            continue
        if runs and runs[-1][1] == code - 1 and runs[-1][2] == klass:
            runs[-1] = (runs[-1][0], code, klass)
        else:
            runs.append((code, code, klass))
    return runs


def decompositions() -> list[tuple[int, str]]:
    """List each character outside the Hangul syllables with its full canonical decomposition."""
    found = []
    for code in CODE_POINTS:
        if code in HANGUL_SYLLABLES or 0xD800 <= code <= 0xDFFF:
            continue
        decomposed = unicodedata.normalize("NFD", chr(code))
        if decomposed != chr(code):
            found.append((code, decomposed))
    return found


def compositions() -> list[tuple[str, int]]:
    """List each pair of characters canonical composition joins, with the character it gives."""
    found = []
    for code in CODE_POINTS:
        if code in HANGUL_SYLLABLES or 0xD800 <= code <= 0xDFFF:
            continue
        parts = unicodedata.decomposition(chr(code)).split()
        if len(parts) != 2 or parts[0].startswith("<"):
            continue
        pair = "".join(chr(int(part, 16)) for part in parts)
        if unicodedata.normalize("NFC", pair) == chr(code):
            found.append((pair, code))
    return found


def render() -> str:
    """Write the data file's text."""
    version = ".".join(str(part) for part in sys.version_info[:3])
    lines = [f"# Unicode's canonical normalization data, written by tests/support/normalization.py from Python {version}.",
             f"unicode {unicodedata.unidata_version}"]
    lines += [f"class {start:04X} {end:04X} {klass}" for start, end, klass in combining_runs()]
    lines += [f"decomposed {code:04X} " + " ".join(f"{ord(ch):04X}" for ch in text) for code, text in decompositions()]
    lines += [f"composed {ord(pair[0]):04X} {ord(pair[1]):04X} {code:04X}" for pair, code in compositions()]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    DATA_FILE.write_text(render())
