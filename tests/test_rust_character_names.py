"""saw-utils and the running Python decode `\\N{…}` in a `$'…'` string alike: every stored name and alias,
every derived name and Hangul syllable, and the forms Python rejects. The data file comes from one Python.
Another Python differs from it only where one Unicode version assigns a character, or gives it an alias,
that the other does not, and where a Python before 3.13 reads derived names by its older rules."""
import re
import shutil
import sys
import unicodedata
import unittest

from tests.support import character_names as names
from tests.support import characters
from tests.support.rust_probe import ProbeCase

_TAB, _SHARP_S, _MICRO, _CYRILLIC_A, _BACKSLASH = chr(0x09), chr(0xDF), chr(0xB5), chr(0x410), chr(0x5C)
_NAMED_SEQUENCES = ("LATIN CAPITAL LETTER A WITH MACRON AND GRAVE", "KEYCAP NUMBER SIGN", "TAMIL SYLLABLE KSSA")
_CJK_UNIFIED, _TANGUT = "CJK UNIFIED IDEOGRAPH-", "TANGUT IDEOGRAPH-"
_REJECTED = ("", " ", "LATIN  SMALL LETTER A", " LATIN SMALL LETTER A", "LATIN SMALL LETTER A ",
             f"LATIN{_TAB}SMALL LETTER A", "LATIN_SMALL_LETTER_A", "LATIN-SMALL LETTER A", "HYPHEN MINUS",
             f"CRO{_SHARP_S} MARK", f"cro{_SHARP_S} mark", f"{_MICRO}ICRO SIGN", f"LATIN SMALL LETTER {_CYRILLIC_A}",
             f"LATIN SMALL LETTER {_BACKSLASH}x41", "HANGUL SYLLABLE", "HANGUL SYLLABLE ", "HANGUL SYLLABLES GA",
             "HANGUL SYLLABLE-GA", "HANGUL SYLLABLE  GA", "HANGUL SYLLABLE GAX", "CJK UNIFIED IDEOGRAPH-",
             "CJK UNIFIED IDEOGRAPH- 4E00", "CJK UNIFIED IDEOGRAPH-+4E00", "CJK UNIFIED IDEOGRAPH-4E00 ",
             "CJK UNIFIED IDEOGRAPH-0x4E00", "EGYPTIAN HIEROGLYPH-13000", "LF ", "BYTE  ORDER MARK") + _NAMED_SEQUENCES


def _unicode(version: str) -> tuple[int, int]:
    """Read a Unicode version's major and minor numbers. Takes the version. Returns them."""
    return tuple(int(part) for part in version.split(".")[:2])


def _read_by_older_rules(spelling: str, rust: int | None, python: int | None) -> bool:
    """Tell whether a Python before 3.13 decodes a spelling differently from Rust in one of the ways its older
    rules read derived names: the CJK unified ideograph and Hangul syllable names in upper case alone, a CJK
    unified ideograph's code point also with a leading zero, and no Tangut ideograph name. Takes the spelling
    and both answers. Returns the answer."""
    if sys.version_info >= (3, 13):
        return False
    upper = spelling.upper()
    tangut = re.fullmatch(f"{_TANGUT}([0-9A-F]+)", upper)
    if python is None and tangut is not None:
        return rust == int(tangut.group(1), 16)
    if python is None and spelling != upper and upper.startswith((_CJK_UNIFIED, names.HANGUL_PREFIX)):
        return rust is not None and rust == names.decoded(upper)
    leading_zero = re.fullmatch(f"{_CJK_UNIFIED}0([0-9A-F]{{4}})", spelling)
    return rust is None and leading_zero is not None and python == int(leading_zero.group(1), 16)


def _derived_forms(prefix: str, code: int) -> list[str]:
    """Spell a derived name in the forms Python accepts or rejects. Takes the prefix and the code point.
    Returns the spellings."""
    written = f"{code:04X}"
    return [prefix + written, (prefix + written).lower(), prefix.lower() + written, f"{prefix}0{written}",
            f"{prefix}{code:06X}", prefix + written[:-1], f"{prefix}{written}0"]


def _hangul_spellings(data: dict) -> list[str]:
    """Spell every Hangul syllable, in upper and lower case, and run-together parts that build none.
    Takes the data. Returns the spellings."""
    lead, vowel, tail = (data["jamo"][column] for column in names.HANGUL_COUNTS)
    syllables = [f"{names.HANGUL_PREFIX}{a}{b}{c}" for a in lead for b in vowel for c in tail]
    runs = [f"{names.HANGUL_PREFIX}{a}{c}" for a in lead for c in tail if c]
    runs += [f"{names.HANGUL_PREFIX}{b}{a}{b}" for a in lead if a for b in vowel]
    runs += [f"{names.HANGUL_PREFIX}{a}{b}{c}{c}" for a in lead[:3] for b in vowel for c in tail if c]
    return syllables + [spelling.lower() for spelling in syllables] + runs


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class CharacterNamesMatchPython(ProbeCase):

    package = "saw-utils"
    example = "character_names_probe"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.data = names.read_data(names.DATA_FILE.read_text(encoding="utf-8"))
        assigned = characters.read_data(characters.DATA_FILE.read_text(encoding="utf-8"))
        if assigned["unicode"] != cls.data["unicode"]:
            raise AssertionError(f"the name data is Unicode {cls.data['unicode']}, the character data {assigned['unicode']}")
        here = {code for first, last in characters.rule_ranges(characters.RULES["assigned"]) for code in range(first, last + 1)}
        cls.assigned_in_one_version = here ^ assigned["assigned"]
        cls.same_unicode = cls.data["unicode"] == unicodedata.unidata_version
        cls.older_python = _unicode(unicodedata.unidata_version) < _unicode(cls.data["unicode"])

    def _answers(self, spellings: list[str]) -> list[tuple[str, int | None, int | None, int | None]]:
        """Ask Rust and Python for each spelling. Takes the spellings. Returns, for each, the spelling, the
        code point Rust's lookup and Rust's decoding give and the one Python's decoding gives."""
        answers = self.probe(spellings)
        return [(spelling, found, decoded, names.decoded(spelling)) for spelling, (found, decoded) in zip(spellings, answers)]

    def _assert_same(self, answers, allowed=lambda spelling, rust, python: False) -> None:
        """Check Rust decodes each spelling as Python does, but where `allowed` excuses it. Takes the answers
        and the excuse. Returns nothing."""
        differ = [(spelling, rust, python) for spelling, _, rust, python in answers
                  if rust != python and not allowed(spelling, rust, python)]
        self.assertEqual(differ[:20], [])
        self.assertEqual([spelling for spelling, found, rust, _ in answers if found != rust and spelling.isascii()], [])

    def _assigned_in_one_version(self, _spelling, rust, python) -> bool:
        """Tell whether only one side decodes a spelling, to a character one Unicode version assigns and the
        other does not. Takes the spelling and both answers. Returns the answer."""
        known = [code for code in (rust, python) if code is not None]
        return len(known) == 1 and known[0] in self.assigned_in_one_version

    def _alias_added_later(self, spelling, rust, python) -> bool:
        """Tell whether an older Python decodes no alias where Rust decodes the one the data holds, an alias a
        later Unicode version added. Takes the spelling and both answers. Returns the answer."""
        return python is None and self.older_python and rust == self.data["aliases"].get(spelling.upper())

    def test_every_stored_name_and_alias_decodes_alike(self):
        stored = list(self.data["names"])
        self._assert_same(self._answers(stored + [name.lower() for name in stored]), self._assigned_in_one_version)
        aliases = list(self.data["aliases"])
        self._assert_same(self._answers(aliases + [alias.lower() for alias in aliases]), self._alias_added_later)

    def test_each_derived_rule_holds_over_its_range_and_stops_at_its_ends(self):
        spellings = []
        for prefix, first, last in self.data["rules"]:
            spellings += [f"{prefix}{code:04X}" for code in range(first - 1, last + 2)]
            spellings += _derived_forms(prefix, first) + _derived_forms(prefix, last)
        excused = lambda spelling, rust, python: (self._assigned_in_one_version(spelling, rust, python)  # noqa: E731
                                                  or _read_by_older_rules(spelling, rust, python))
        self._assert_same(self._answers(spellings), excused)

    def test_the_rules_name_every_code_point_that_has_a_derived_name(self):
        kept = {(prefix, code) for prefix, first, last in self.data["rules"] for code in range(first, last + 1)}
        measured = {(prefix, code) for prefix, first, last in names.derived_rules() for code in range(first, last + 1)}
        older = sys.version_info < (3, 13)
        differ = [(prefix, code) for prefix, code in kept ^ measured if code not in self.assigned_in_one_version
                  and not (older and prefix == _TANGUT and (prefix, code) in kept)]
        self.assertEqual(sorted(differ), [])

    def test_hangul_syllables_read_their_parts_alike(self):
        self._assert_same(self._answers(_hangul_spellings(self.data)), _read_by_older_rules)

    def test_the_rejected_forms_decode_to_nothing(self):
        answers = self._answers(list(_REJECTED))
        self.assertEqual([spelling for spelling, _, _, python in answers if python is not None], [])
        self._assert_same(answers)

    def test_the_data_holds_every_alias_of_the_pinned_aliases_file_and_no_other(self):
        pinned = names.aliases(names.ALIASES_FILE)
        self.assertEqual(sorted((code, alias) for alias, code in self.data["aliases"].items()), pinned)
        for code, alias in pinned:
            python = names.decoded(alias)
            if not (python is None and self.older_python):
                self.assertEqual(python, code, alias)

    def test_the_data_file_is_what_the_writer_writes_for_its_unicode_version(self):
        if not self.same_unicode:
            self.skipTest(f"the data file is written from Unicode {self.data['unicode']}")
        written, kept = names.render().splitlines(), names.DATA_FILE.read_text(encoding="utf-8").splitlines()
        self.assertEqual(written[2:], kept[2:])


if __name__ == "__main__":
    unittest.main()
