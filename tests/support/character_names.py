#!/usr/bin/env python3
"""The Unicode character names and aliases Python's `unicode_escape` codec accepts in `\\N{…}`, and the
data file saw-utils reads them from. `python -m tests.support.character_names [ALIASES]` writes the file
from the running interpreter and the Unicode name aliases file, `data/NameAliases-16.0.0.txt` here by
default."""
from __future__ import annotations

import os
import re
import sys
import unicodedata
from pathlib import Path

DATA_FILE = Path(__file__).resolve().parents[2] / "crates" / "saw-utils" / "data" / "character_names.txt"
ALIASES_FILE = Path(__file__).resolve().parent / "data" / "NameAliases-16.0.0.txt"
CODE_POINTS = range(0x110000)
DERIVED_PREFIXES = ("CJK UNIFIED IDEOGRAPH-", "CJK COMPATIBILITY IDEOGRAPH-", "EGYPTIAN HIEROGLYPH-",
                    "KHITAN SMALL SCRIPT CHARACTER-", "NUSHU CHARACTER-", "TANGUT IDEOGRAPH-")
HANGUL_PREFIX = "HANGUL SYLLABLE "
HANGUL_COUNTS = {"lead": 19, "vowel": 21, "tail": 28}
_NAME_FORM = re.compile(r"[A-Z0-9][A-Z0-9 -]*\Z")
_BACKSLASH = chr(92)


def decoded(name: str) -> int | None:
    """Decode `\\N{name}` as main decodes a `$'…'` string. Takes the name. Returns the code point, or
    None when Python rejects the name."""
    try:
        text = (_BACKSLASH + "N{" + name + "}").encode("latin-1", "backslashreplace").decode("unicode_escape")
    except (UnicodeError, ValueError):
        return None
    return ord(text) if len(text) == 1 else None


def ranges_of(codes) -> list[tuple[int, int]]:
    """Group code points into runs. Takes them in rising order. Returns the inclusive ranges."""
    ranges: list[tuple[int, int]] = []
    for code in codes:
        if ranges and ranges[-1][1] == code - 1:
            ranges[-1] = (ranges[-1][0], code)
        else:
            ranges.append((code, code))
    return ranges


def _looked_up(name: str) -> int | None:
    """Look a name up in `unicodedata`. Takes the name. Returns the code point, or None."""
    try:
        found = unicodedata.lookup(name)
    except KeyError:
        return None
    return ord(found) if len(found) == 1 else None


def derived_rules() -> list[tuple[str, int, int]]:
    """Measure the code points each derived-name prefix names, first through `unicodedata.lookup` and
    then through the codec. Returns `(prefix, first, last)` ranges."""
    rules = []
    for prefix in DERIVED_PREFIXES:
        candidates = (code for code in CODE_POINTS if _looked_up(f"{prefix}{code:04X}") == code)
        named = [code for code in candidates if decoded(f"{prefix}{code:04X}") == code]
        rules += [(prefix, first, last) for first, last in ranges_of(named)]
    return rules


def hangul() -> tuple[int, int, dict[str, list[str]]]:
    """Split the Hangul syllable names into the parts they are built from. Returns the first and last
    syllable and the lead, vowel and tail parts in index order."""
    syllables = [code for code in CODE_POINTS if unicodedata.name(chr(code), "").startswith(HANGUL_PREFIX)]
    first, last = syllables[0], syllables[-1]
    vowels, tails = HANGUL_COUNTS["vowel"], HANGUL_COUNTS["tail"]
    _require(len(syllables) == last - first + 1 == HANGUL_COUNTS["lead"] * vowels * tails, "the syllables run apart")

    def spelled(code: int) -> str:
        """Give a syllable's name without its prefix. Takes the code point. Returns the parts."""
        return unicodedata.name(chr(code))[len(HANGUL_PREFIX):]
    by_vowel = [spelled(first + index * tails) for index in range(vowels)]
    lead_zero = os.path.commonprefix(by_vowel)
    parts = {"vowel": [name[len(lead_zero):] for name in by_vowel]}
    parts["lead"] = [spelled(first + index * vowels * tails)[:-len(parts["vowel"][0])]
                     for index in range(HANGUL_COUNTS["lead"])]
    parts["tail"] = [spelled(first + index)[len(lead_zero + parts["vowel"][0]):] for index in range(tails)]
    for code in syllables:
        lead, rest = divmod(code - first, vowels * tails)
        vowel, tail = divmod(rest, tails)
        _require(spelled(code) == parts["lead"][lead] + parts["vowel"][vowel] + parts["tail"][tail],
                 f"U+{code:04X} is not built from its parts")
    return first, last, parts


def stored_names() -> list[tuple[int, str]]:
    """List the names Python stores, leaving out the names it derives. Returns `(code point, name)` pairs."""
    stored = []
    for code in CODE_POINTS:
        name = unicodedata.name(chr(code), None)
        if name is None or name.startswith(HANGUL_PREFIX) or name.startswith(DERIVED_PREFIXES):
            continue
        _require(not name.endswith(f"-{code:04X}"), f"{name} looks derived by a prefix this file does not list")
        stored.append((code, name))
    return stored


def aliases(path: Path) -> list[tuple[int, str]]:
    """Read the Unicode name aliases file. Takes its path. Returns `(code point, alias)` pairs."""
    found = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            code, alias, _kind = line.split(";")
            found.append((int(code, 16), alias))
    return sorted(found)


def _require(holds: bool, why: str) -> None:
    """Stop the writer when a fact about the data fails. Takes the fact and what failed. Returns nothing."""
    if not holds:
        raise SystemExit(f"tests/support/character_names.py: {why}")


def render(aliases_file: Path = ALIASES_FILE) -> str:
    """Write the data file's text from the running interpreter and an aliases file. Takes the aliases
    file's path. Returns the text."""
    version = sys.version.split()[0]
    first, last, parts = hangul()
    names, alias_pairs = stored_names(), aliases(aliases_file)
    for code, name in names + alias_pairs:
        _require(bool(_NAME_FORM.match(name)), f"{name!r} has a character outside A-Z, 0-9, space and hyphen")
        _require(not name.startswith((HANGUL_PREFIX, *DERIVED_PREFIXES)), f"{name} starts with a derived prefix")
        _require(decoded(name) == code, f"Python does not decode {name} to U+{code:04X}")
    _require(len({name for _, name in names + alias_pairs}) == len(names) + len(alias_pairs), "two entries share a name")
    lines = [f"# Unicode character names and aliases, written by tests/support/character_names.py from Python "
             f"{version} and {aliases_file.name}.", f"python {version}", f"unicode {unicodedata.unidata_version}",
             f"hangul {first:04X} {last:04X}"]
    lines += [f"jamo {column} {index} {part}".rstrip() for column in HANGUL_COUNTS for index, part in enumerate(parts[column])]
    lines += [f"rule {first:04X} {last:04X} {prefix}" for prefix, first, last in derived_rules()]
    lines += [f"alias {code:04X} {alias}" for code, alias in alias_pairs]
    lines += ["names"] + [f"{code:04X} {name}" for code, name in names]
    return "\n".join(lines) + "\n"


def read_data(text: str) -> dict:
    """Read the data file's text. Takes the text. Returns its versions, the Hangul range and parts, the
    derived-name rules, the aliases and the stored names."""
    data: dict = {"jamo": {column: [] for column in HANGUL_COUNTS}, "rules": [], "aliases": {}, "names": {}}
    lines = iter(text.splitlines())
    for line in lines:
        if line.startswith("#"):
            continue
        kind, _, rest = line.partition(" ")
        if kind == "names":
            break
        if kind in ("python", "unicode"):
            data[kind] = rest
        elif kind == "hangul":
            data["hangul"] = tuple(int(field, 16) for field in rest.split(" "))
        elif kind == "jamo":
            column, _, part = rest.partition(" ")
            data["jamo"][column].append(part.partition(" ")[2])
        elif kind == "rule":
            first, last, prefix = rest.split(" ", 2)
            data["rules"].append((prefix, int(first, 16), int(last, 16)))
        elif kind == "alias":
            code, alias = rest.split(" ", 1)
            data["aliases"][alias] = int(code, 16)
    for line in lines:
        code, name = line.split(" ", 1)
        data["names"][name] = int(code, 16)
    return data


if __name__ == "__main__":
    DATA_FILE.write_text(render(Path(sys.argv[1]) if len(sys.argv) > 1 else ALIASES_FILE), encoding="utf-8")
