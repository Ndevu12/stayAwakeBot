#!/usr/bin/env python3
"""Python's HTML character references from the running interpreter, and the data file saw-utils
reads them from: the HTML5 named references, the numeric references HTML replaces, and the code
points it drops. `python -m tests.support.html_entities` writes the file."""
from __future__ import annotations

import html
import sys
from html.entities import html5
from pathlib import Path

DATA_FILE = Path(__file__).resolve().parents[2] / "crates" / "saw-utils" / "data" / "html_entities.txt"


def render() -> str:
    """Write the data file's text from the running interpreter. Returns the text."""
    version = sys.version.split()[0]
    lines = [f"# Python's HTML character references, written by tests/support/html_entities.py from Python {version}.",
             f"python {version}"]
    lines += [f"named {name} " + " ".join(f"{ord(ch):04X}" for ch in value) for name, value in sorted(html5.items())]
    lines += [f"replaced {code:04X} {ord(value):04X}" for code, value in sorted(html._invalid_charrefs.items())]
    lines += [f"dropped {code:04X}" for code in sorted(html._invalid_codepoints)]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    DATA_FILE.write_text(render(), encoding="utf-8")
